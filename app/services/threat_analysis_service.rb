require "net/http"
require "uri"

class ThreatAnalysisService
  DEFAULT_BRIDGE_URL = "http://localhost:8080"
  DEFAULT_OLLAMA_URL = "http://localhost:11434"
  DEFAULT_MODEL      = "qwen2.5:7b-bolt"
  DEFAULT_TIMEOUT    = 1200
  SCAN_PATH          = "/scan"
  OLLAMA_CHAT_PATH   = "/api/chat"

  # ── Ollama tool definition (OpenAI / Ollama format) ───────────────────────
  # Step 2 forces this tool call to guarantee structured output with CVSS,
  # relevance, and threat level — the same schema we originally built for Claude.
  ASSESSMENT_TOOL = {
    type: "function",
    function: {
      name: "submit_threat_assessment",
      description: "Submit the final structured threat assessment after analysing scan results, IOCs, and company infrastructure.",
      parameters: {
        type: "object",
        required: %w[overall_threat_level cvss_base_score executive_summary relevant_iocs recommended_actions],
        properties: {
          overall_threat_level: {
            type: "string",
            enum: %w[CRITICAL HIGH MEDIUM LOW NONE],
            description: "Highest threat level to the company based on combined scan findings and IOC relevance."
          },
          cvss_base_score: {
            type: "number",
            description: "CVSS 3.1 base score (0.0–10.0) for the most severe relevant indicator. 0.0 if nothing relevant."
          },
          executive_summary: {
            type: "string",
            description: "3–5 sentence plain-language summary covering what was found, what is relevant to the company, and why it matters."
          },
          relevant_iocs: {
            type: "array",
            description: "Only IOCs that are relevant to this company. Empty array if none.",
            items: {
              type: "object",
              required: %w[value type relevance reason cvss_score],
              properties: {
                value:      { type: "string" },
                type:       { type: "string", description: "IPv4 | Domain | URL | MD5 | SHA256 | CVE | etc." },
                relevance:  {
                  type: "string",
                  enum: %w[DIRECT INDIRECT CONTEXTUAL],
                  description: "DIRECT=overlaps company IP/domain. INDIRECT=targets company tech stack. CONTEXTUAL=same campaign/actor."
                },
                reason:     { type: "string", description: "One sentence explaining the relevance." },
                cvss_score: { type: "number", description: "CVSS 3.1 base score (0.0–10.0) for this IOC." }
              }
            }
          },
          ioc_categories_summary: {
            type: "object",
            description: "Brief per-category analysis, e.g. {'IPv4': '2 of 5 relevant — C2 overlap with ASN', 'CVE': 'CVE-2024-1234 affects company Rails version'}",
            additionalProperties: { type: "string" }
          },
          threat_actor_context: {
            type: "string",
            description: "Threat actor / campaign attribution if identifiable from the article or scan. Empty string if unknown."
          },
          recommended_actions: {
            type: "array",
            description: "Prioritised, actionable remediation steps. Most urgent first.",
            items: { type: "string" }
          }
        }
      }
    }
  }.freeze

  def initialize(threat_analysis)
    @analysis    = threat_analysis
    @company     = threat_analysis.company
    @extraction  = threat_analysis.ioc_extraction
    @bridge_url  = threat_analysis.bridge_url.presence   || DEFAULT_BRIDGE_URL
    @ollama_url  = ENV.fetch("OLLAMA_URL", DEFAULT_OLLAMA_URL)
    @model       = threat_analysis.ollama_model.presence || DEFAULT_MODEL
    @timeout     = threat_analysis.bridge_timeout.presence || DEFAULT_TIMEOUT
  end

  def call
    # ── Step 1: active reconnaissance via the bridge ─────────────────────────
    # IOC enrichment is done at extraction time (IocEnrichmentJob). Log whether
    # enriched context is available so the analyst can see it in the progress log.
    ec = @extraction.enriched_context
    if @extraction.enriched?
      @analysis.log_progress(
        "Enriched IOC context loaded — #{Array(ec['iocs']).length} IOCs annotated. " \
        "Threat actor: #{ec['threat_actor'].presence || 'unknown'}."
      )
    else
      @analysis.log_progress("Enriched IOC context not yet available — using raw IOCs.")
    end
    target = @analysis.bridge_target.presence || derive_target rescue "unknown"
    @analysis.log_progress("Bridge scan started — target: #{target}, model: #{@model}, timeout: #{@timeout}s")

    bridge_raw = post_to_bridge(build_bridge_payload)

    elapsed = bridge_raw["elapsed"] || bridge_raw["duration"] || "?"
    scan_size = (bridge_raw["analysis"] || bridge_raw["result"] || bridge_raw["output"] || "").length
    @analysis.log_progress("Bridge scan complete (#{elapsed}s elapsed, #{scan_size} chars returned). Running structured assessment...")

    # ── Step 2: structured threat intel assessment via direct Ollama ──────────
    # Best-effort — if Ollama is unavailable or times out we still persist the
    # bridge output and mark the analysis completed so the job doesn't hang.
    structured   = {}
    ollama_error = nil

    begin
      structured = structured_assessment(bridge_raw)
      @analysis.log_progress("Structured assessment complete — threat level: #{structured['overall_threat_level']}, CVSS: #{structured['cvss_base_score']}, relevant IOCs: #{Array(structured['relevant_iocs']).length}")
    rescue => e
      ollama_error = e.message
      @analysis.log_progress("Structured assessment failed (#{e.class.name}): #{e.message}. Saving bridge output only.")
      Rails.logger.warn "[ThreatAnalysis] Structured assessment failed (#{e.class}): #{e.message}"
    end

    # ── Persist merged result ─────────────────────────────────────────────────
    final_assessment = structured.merge(
      "tool_outputs" => extract_bridge_tool_outputs(bridge_raw),
      "ollama_error" => ollama_error
    ).compact

    if final_assessment["executive_summary"].blank?
      final_assessment["executive_summary"] =
        bridge_raw["analysis"] || bridge_raw["result"] || bridge_raw["output"]
    end

    @analysis.update!(
      status:               "completed",
      assessment:           final_assessment,
      overall_threat_level: structured["overall_threat_level"],
      cvss_score:           structured["cvss_base_score"],
      model_used:           @model,
      input_tokens:         bridge_raw["prompt_eval_count"],
      output_tokens:        bridge_raw["eval_count"]
    )

  rescue => e
    @analysis.log_progress("Job failed — #{e.message}")
    @analysis.update!(status: "failed", error_message: e.message)
    raise
  end

  private

  # ── Step 1: bridge payload ────────────────────────────────────────────────

  def build_bridge_payload
    primary_target = @analysis.bridge_target.presence || derive_target
    ec = @extraction.enriched_context

    {
      target:       primary_target,
      targets:      Array(primary_target),
      # Enriched IOC list gives the bridge LLM role + context per indicator
      # so it can make informed tool-selection decisions. Falls back to flat
      # list if enrichment didn't run.
      iocs:         bridge_ioc_list(ec),
      infra:        @company.infrastructure_summary,
      # Article-level context fields for the bridge prompt
      article_summary: ec["article_summary"],
      threat_actor:    ec["threat_actor"],
      campaign:        ec["campaign"],
      attack_phases:   ec["attack_phases"],
      recommended_focus: ec["recommended_focus"],
      instructions:   @analysis.analysis_instructions.presence || default_bridge_instructions(ec),
      model:          @model,
      timeout:        @timeout.to_i
    }.compact
  end

  # Returns enriched IOC descriptions when available, raw values otherwise.
  def bridge_ioc_list(ec)
    enriched = Array(ec["iocs"])
    return collect_iocs if enriched.empty?

    enriched.map do |ioc|
      tools = Array(ioc["suggested_tools"]).join(", ")
      tools_hint = tools.present? ? " [suggested: #{tools}]" : ""
      "#{ioc['value']} (#{ioc['type']}) — #{ioc['role']}: #{ioc['context']}#{tools_hint} [severity: #{ioc['severity']}]"
    end
  end

  def derive_target
    iocs = @extraction.iocs
    return iocs["ipv4"].first                                if iocs["ipv4"].present?
    return iocs["domains"].first                             if iocs["domains"].present?
    return @company.domains_list.first                       if @company.domains_list.any?
    return @company.ip_ranges_list.first&.split("/")&.first  if @company.ip_ranges_list.any?
    raise "No target could be derived — please set Bridge Target manually."
  end

  def collect_iocs
    @extraction.iocs.values.flatten.uniq.compact
  end

  def default_bridge_instructions(ec = {})
    parts = []

    # Prioritise CVE verification when CVEs are present
    parts << "CVE verification: #{@extraction.iocs['cves'].join(', ')}" if @extraction.iocs["cves"].present?

    # Collect all suggested tools across enriched IOCs and make them explicit
    if ec["iocs"].present?
      all_tools = Array(ec["iocs"]).flat_map { |i| Array(i["suggested_tools"]) }.uniq.compact
      parts << "prioritise these tools: #{all_tools.join(', ')}" if all_tools.any?

      critical = Array(ec["iocs"]).select { |i| i["severity"] == "critical" }.map { |i| i["value"] }
      parts << "critical IOCs to focus on: #{critical.join(', ')}" if critical.any?
    end

    parts << "fast triage — prioritise high and critical severity findings"
    parts.join("; ")
  end

  # ── Step 1: HTTP call — streaming first, sync fallback ───────────────────

  def post_to_bridge(payload)
    stream_from_bridge(payload)
  rescue => e
    Rails.logger.warn "[ThreatAnalysis] Streaming failed (#{e.class}: #{e.message}) — falling back to sync /scan"
    @analysis.log_progress("Streaming unavailable (#{e.message.truncate(80)}) — using sync bridge call")
    sync_post_to_bridge(payload)
  end

  # Connects to /scan/stream, writes one ScanEvent row per NDJSON event,
  # logs tool activity to progress_log, and returns a hash that mirrors
  # the shape the rest of the service expects (same keys as sync response).
  def stream_from_bridge(payload)
    final_event = nil
    start_ts    = {}   # seq => ts_ms of the matching tool_start, for elapsed calc

    BoltBridge.scan_stream(**payload.symbolize_keys) do |ev|
      # Persist every event — the show page reads these for the live timeline
      @analysis.scan_events.create!(
        event_type: ev["type"],
        seq:        ev["seq"],
        tool:       ev["tool"],
        args:       ev["args"].is_a?(Hash) ? ev["args"].map { |k, v| "#{k}:#{v}" }.join(" ") : ev["args"],
        status:     ev["status"] || (ev["type"] == "final" ? (ev["ok"] ? "ok" : "error") : nil),
        result:     ev.values_at("result", "output", "message").compact.first,
        ts_ms:      ev["ts_ms"],
      )

      case ev["type"]
      when "start"
        @analysis.log_progress("Bridge stream started — model: #{ev['model']}")

      when "tool_start"
        start_ts[ev["seq"]] = ev["ts_ms"].to_i
        @analysis.log_progress("[#{ev['seq']}] → #{ev['tool']}  #{ev['args']}")

      when "tool_end"
        elapsed = ev["ts_ms"].to_i - start_ts.fetch(ev["seq"], ev["ts_ms"].to_i)
        elapsed_s = (elapsed / 1000.0).round(1)
        preview   = ev["result"].to_s.truncate(120)
        @analysis.log_progress(
          "[#{ev['seq']}] #{ev['status'] == 'ok' ? '✓' : '✗'} #{ev['tool']} " \
          "(#{elapsed_s}s)#{preview.present? ? " — #{preview}" : ''}"
        )

      when "error"
        @analysis.log_progress("Bridge error: #{ev['message']}")

      when "final"
        dur = ev["duration_ms"] ? "#{(ev['duration_ms'] / 1000.0).round(1)}s" : "?"
        @analysis.log_progress(
          "Bridge stream complete — #{ev['ok'] ? 'OK' : 'FAILED'} in #{dur}, " \
          "#{Array(ev['tool_calls']).length} tool calls"
        )
        final_event = ev
      end
    end

    raise "Bridge returned no final event — connection may have closed prematurely" if final_event.nil?

    {
      "output"      => final_event["output"],
      "analysis"    => final_event["output"],
      "tool_calls"  => final_event["tool_calls"],
      "duration_ms" => final_event["duration_ms"],
      "exit_code"   => final_event["exit_code"],
    }.compact
  end

  # Original synchronous call — used as fallback when /scan/stream isn't available.
  def sync_post_to_bridge(payload)
    response = HTTParty.post(
      "#{@bridge_url}#{SCAN_PATH}",
      headers: { "Content-Type" => "application/json" },
      body:    payload.to_json,
      timeout: @timeout.to_i + 60
    )

    unless response.success?
      detail = response.parsed_response.is_a?(Hash) ? response.parsed_response["error"] : response.body
      raise "Bridge API error (HTTP #{response.code}): #{detail}"
    end

    response.parsed_response

  rescue HTTParty::Error, SocketError, Errno::ECONNREFUSED => e
    raise "Cannot reach bridge at #{@bridge_url}#{SCAN_PATH} — is bridge-api.py running? (#{e.message})"
  end

  # ── Step 2: structured Ollama assessment ──────────────────────────────────

  def structured_assessment(bridge_raw)
    messages = [
      { role: "system", content: assessment_system_prompt },
      { role: "user",   content: assessment_user_message(bridge_raw) }
    ]

    # Pass 1 — tool calling (structured output enforced by function signature)
    @analysis.log_progress("Ollama pass 1 — requesting structured tool call (submit_threat_assessment)...")
    response = ollama_chat(messages: messages, tools: [ ASSESSMENT_TOOL ], label: "Pass 1")
    message  = response["message"] || {}
    result   = extract_tool_call(message)

    # Pass 2 — JSON format mode fallback (model didn't return a tool call)
    if result.nil?
      Rails.logger.info "[ThreatAnalysis] Tool call not returned; retrying with JSON format mode"
      @analysis.log_progress("Ollama pass 1 — no tool call returned. Retrying with JSON format mode...")
      response = ollama_chat(messages: build_json_fallback_messages(bridge_raw), format: "json", label: "Pass 2")
      message  = response["message"] || {}
      result   = extract_json_from_content(message["content"])
    end

    result || { "executive_summary" => message["content"].to_s, "relevant_iocs" => [], "recommended_actions" => [] }
  end

  # Streams the Ollama /api/chat response via Net::HTTP so we can report
  # token-generation progress in real time. Updates progress_log every
  # PROGRESS_INTERVAL seconds while the model is generating.
  PROGRESS_INTERVAL = 12 # seconds between DB progress writes

  def ollama_chat(messages:, tools: nil, format: nil, label: "Ollama")
    body = { model: @model, messages: messages, stream: true }
    body[:tools]  = tools  if tools
    body[:format] = format if format

    uri = URI("#{@ollama_url}#{OLLAMA_CHAT_PATH}")

    content_buf    = +""
    tool_calls_buf = nil
    token_count    = 0
    last_logged_at = Time.current

    Net::HTTP.start(uri.host, uri.port, read_timeout: 240, open_timeout: 10) do |http|
      req      = Net::HTTP::Post.new(uri, "Content-Type" => "application/json")
      req.body = body.to_json

      http.request(req) do |response|
        unless response.is_a?(Net::HTTPSuccess)
          body_str = response.read_body.to_s.slice(0, 300)
          raise "Ollama error (HTTP #{response.code}): #{body_str}"
        end

        response.read_body do |chunk|
          chunk.each_line do |line|
            line.strip!
            next if line.empty?

            data = JSON.parse(line) rescue next
            msg  = data["message"] || {}

            content_buf    << msg["content"].to_s
            tool_calls_buf  = msg["tool_calls"] if msg["tool_calls"]
            token_count    += 1 unless data["done"]

            # Throttled progress update while generating
            if !data["done"] && (Time.current - last_logged_at) >= PROGRESS_INTERVAL
              @analysis.log_progress(
                "#{label} generating... #{token_count} tokens so far " \
                "(#{content_buf.length} chars)"
              )
              last_logged_at = Time.current
            end

            if data["done"]
              eval_count   = data["eval_count"]   || token_count
              prompt_count = data["prompt_eval_count"] || 0
              @analysis.log_progress(
                "#{label} complete — #{eval_count} output tokens, " \
                "#{prompt_count} prompt tokens, " \
                "#{(data['eval_duration'].to_f / 1_000_000_000).round(1)}s generation"
              )
            end
          end
        end
      end
    end

    final_message = { "role" => "assistant", "content" => content_buf }
    final_message["tool_calls"] = tool_calls_buf if tool_calls_buf
    { "message" => final_message }

  rescue Net::OpenTimeout, Errno::ECONNREFUSED, SocketError => e
    raise "Cannot reach Ollama at #{@ollama_url} — is Ollama running? (#{e.message})"
  rescue Net::ReadTimeout => e
    raise "Ollama timed out after 240s — model may be overloaded or context too large (#{e.message})"
  end

  # ── Prompts ───────────────────────────────────────────────────────────────

  def assessment_system_prompt
    <<~PROMPT
      You are a senior threat intelligence analyst specialising in correlating active scan
      findings with known Indicators of Compromise and corporate infrastructure profiles.

      You have two data sources:
        1. A company's known infrastructure (IP ranges, domains, mail servers, ASNs, tech stack).
        2. IOCs extracted from a threat intelligence article, enriched with live scan results
           from nmap, nuclei, and other reconnaissance tools.

      Your task:
        • Cross-reference each IOC against the company's infrastructure.
        • Use the scan findings to confirm or elevate the relevance of IOCs.
        • Classify each relevant IOC as DIRECT (overlaps company assets), INDIRECT (targets
          company's known tech stack), or CONTEXTUAL (same threat actor / campaign).
        • Assign a CVSS 3.1 base score to each relevant IOC (consider AV, AC, PR, UI, S, C, I, A).
        • Derive an overall threat level: CRITICAL / HIGH / MEDIUM / LOW / NONE.
        • Recommend concrete, prioritised remediation steps informed by scan findings.

      Be evidence-based. Only include IOCs you can justify. Quality over quantity.
      Always call submit_threat_assessment with your complete structured assessment.
    PROMPT
  end

  def assessment_user_message(bridge_raw)
    raw_output = bridge_raw["analysis"]  ||
                 bridge_raw["result"]    ||
                 bridge_raw["output"]    ||
                 JSON.pretty_generate(bridge_raw.except("model", "elapsed", "duration", "status"))

    scan_output = raw_output.to_s.slice(0, 6_000)
    ec = @extraction.enriched_context

    <<~MSG
      ## Company Infrastructure Profile

      #{@company.infrastructure_summary}

      ---

      ## Threat Intelligence Source

      Article URL:   #{@extraction.url}
      Article Title: #{@extraction.article_title.presence || "(unknown)"}

      #{build_enriched_context_section(ec)}

      ---

      ## Active Scan Results (bridge reconnaissance)

      #{scan_output}

      ---

      Using the company profile, enriched IOC list, and scan findings above, call
      submit_threat_assessment with your complete structured threat assessment.
      Pay particular attention to:
      - Any IOC IPs/domains that overlap with or are adjacent to company infrastructure
      - CVEs that apply to technologies identified in the scan (#{@company.technologies_list.join(', ').presence || 'see infra profile'})
      - Threat actor TTPs relevant to the company's sector and tech stack
      #{ec["recommended_focus"].present? ? "- #{ec['recommended_focus']}" : ""}
    MSG
  end

  def build_enriched_context_section(ec)
    return "## Extracted IOCs\n\n#{build_ioc_section}" if ec.blank? || ec["iocs"].blank?

    lines = []
    lines << "## Threat Context (LLM-enriched from article)"
    lines << ""
    lines << "**Summary:** #{ec['article_summary']}" if ec["article_summary"].present?
    lines << "**Threat Actor:** #{ec['threat_actor']}" if ec["threat_actor"].present?
    lines << "**Campaign:** #{ec['campaign']}" if ec["campaign"].present?
    lines << "**Attack Phases:** #{Array(ec['attack_phases']).join(' → ')}" if ec["attack_phases"].present?
    lines << ""
    lines << "### Enriched IOCs"
    lines << ""
    lines << "| Value | Type | Role | Context | Severity |"
    lines << "|-------|------|------|---------|----------|"
    Array(ec["iocs"]).first(40).each do |ioc|
      lines << "| `#{ioc['value']}` | #{ioc['type']} | #{ioc['role']} | #{ioc['context'].to_s.truncate(80)} | **#{ioc['severity']}** |"
    end
    lines.join("\n")
  end

  def build_json_fallback_messages(bridge_raw)
    schema_hint = <<~HINT
      IMPORTANT: Respond with ONLY valid JSON matching this exact schema — no markdown, no explanation:

      {
        "overall_threat_level": "CRITICAL|HIGH|MEDIUM|LOW|NONE",
        "cvss_base_score": 0.0,
        "executive_summary": "...",
        "threat_actor_context": "...",
        "relevant_iocs": [
          { "value": "...", "type": "IPv4|Domain|CVE|...", "relevance": "DIRECT|INDIRECT|CONTEXTUAL", "reason": "...", "cvss_score": 0.0 }
        ],
        "ioc_categories_summary": { "IPv4": "...", "CVE": "..." },
        "recommended_actions": ["...", "..."]
      }
    HINT

    [
      { role: "system", content: assessment_system_prompt + "\n\n" + schema_hint },
      { role: "user",   content: assessment_user_message(bridge_raw) }
    ]
  end

  def build_ioc_section
    labels = {
      "ipv4"               => "IPv4 Addresses",
      "ipv6"               => "IPv6 Addresses",
      "domains"            => "Domains",
      "urls"               => "URLs",
      "emails"             => "Email Addresses",
      "cves"               => "CVEs",
      "md5"                => "MD5 Hashes",
      "sha1"               => "SHA1 Hashes",
      "sha256"             => "SHA256 Hashes",
      "registry_keys"      => "Registry Keys",
      "file_paths_windows" => "Windows File Paths",
      "bitcoin_addresses"  => "Bitcoin Addresses"
    }

    sections = labels.filter_map do |key, label|
      values = (@extraction.iocs[key] || []).first(40)
      next if values.empty?
      "### #{label} (#{values.length})\n#{values.join("\n")}"
    end

    sections.any? ? sections.join("\n\n") : "_No IOCs extracted._"
  end

  # ── Response parsing ──────────────────────────────────────────────────────

  def extract_tool_call(message)
    tool_calls = message["tool_calls"] || []
    call = tool_calls.find { |tc| tc.dig("function", "name") == "submit_threat_assessment" }
    return nil unless call

    args = call.dig("function", "arguments")
    args.is_a?(String) ? JSON.parse(args) : args
  rescue JSON::ParseError
    nil
  end

  def extract_json_from_content(content)
    return nil if content.blank?
    cleaned = content.gsub(/```(?:json)?\s*/i, "").gsub(/```/, "").strip
    [ cleaned, cleaned[/\{.*\}/m] ].compact.uniq.each do |candidate|
      parsed = JSON.parse(candidate)
      return parsed if parsed.is_a?(Hash) && parsed.key?("overall_threat_level")
    rescue JSON::ParseError
      next
    end
    nil
  end

  def extract_bridge_tool_outputs(bridge_raw)
    # Prefer explicit tool_outputs key; fall back to storing the whole bridge response
    # minus redundant top-level keys already captured elsewhere.
    bridge_raw["tool_outputs"] ||
      bridge_raw["scan_results"] ||
      bridge_raw.except("model", "status", "elapsed", "duration",
                         "prompt_eval_count", "eval_count")
  end
end
