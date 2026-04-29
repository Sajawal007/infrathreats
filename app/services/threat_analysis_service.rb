class ThreatAnalysisService
  DEFAULT_OLLAMA_URL = "http://localhost:11434"
  DEFAULT_MODEL      = "llama3.1:8b"
  CHAT_PATH          = "/api/chat"

  # ── Tool definition (OpenAI / Ollama format) ──────────────────────────────
  # Ollama uses {type: "function", function: {name, description, parameters}}
  # NOT Anthropic's {name, description, input_schema} format.
  ASSESSMENT_TOOL = {
    type: "function",
    function: {
      name: "submit_threat_assessment",
      description: "Submit the completed threat assessment after analysing IOCs against the company infrastructure.",
      parameters: {
        type: "object",
        required: %w[overall_threat_level cvss_base_score executive_summary relevant_iocs recommended_actions],
        properties: {
          overall_threat_level: {
            type: "string",
            enum: %w[CRITICAL HIGH MEDIUM LOW NONE],
            description: "Overall threat level to the company based on the most severe relevant IOC."
          },
          cvss_base_score: {
            type: "number",
            description: "CVSS 3.1 base score (0.0–10.0) for the highest-severity relevant indicator. Use 0.0 if no relevant IOCs."
          },
          executive_summary: {
            type: "string",
            description: "2–4 sentence plain-language summary of the threat and its relevance to this company."
          },
          relevant_iocs: {
            type: "array",
            description: "Only IOCs directly or indirectly relevant to the company. Omit unrelated ones.",
            items: {
              type: "object",
              required: %w[value type relevance reason cvss_score],
              properties: {
                value:      { type: "string", description: "The raw IOC value (IP, domain, hash, CVE ID, etc.)" },
                type:       { type: "string", description: "IOC type: IPv4, Domain, URL, MD5, SHA256, CVE, Registry Key, etc." },
                relevance:  {
                  type: "string",
                  enum: %w[DIRECT INDIRECT CONTEXTUAL],
                  description: "DIRECT = matches company infra. INDIRECT = targets company tech stack. CONTEXTUAL = same threat actor/campaign."
                },
                reason:     { type: "string", description: "One concise sentence explaining the relevance." },
                cvss_score: { type: "number", description: "CVSS 3.1 base score for this specific IOC (0.0–10.0)." }
              }
            }
          },
          ioc_categories_summary: {
            type: "object",
            description: "Short per-category summary (e.g. {'IPv4': '3 of 12 relevant — C2 ranges'}).",
            additionalProperties: { type: "string" }
          },
          threat_actor_context: {
            type: "string",
            description: "Threat actor / campaign attribution from the article, if identifiable. Leave empty string if unknown."
          },
          recommended_actions: {
            type: "array",
            description: "Prioritised, actionable remediation steps for the security team.",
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
    @ollama_url  = threat_analysis.ollama_url.presence  || DEFAULT_OLLAMA_URL
    @model       = threat_analysis.ollama_model.presence || DEFAULT_MODEL
  end

  def call
    # Pass 1 — tool calling (structured output enforced by function signature)
    response = chat(messages: build_messages, tools: [ ASSESSMENT_TOOL ])
    message  = response["message"] || {}

    assessment = extract_tool_call(message)

    # Pass 2 — JSON format mode fallback (model didn't call the tool)
    if assessment.nil?
      Rails.logger.info "[ThreatAnalysis] Tool call not returned by #{@model}; retrying with JSON format mode"
      response  = chat(messages: build_messages(json_schema_hint: true), format: "json")
      message   = response["message"] || {}
      assessment = extract_json_from_content(message["content"])
    end

    if assessment
      save_completed(assessment, response)
    else
      # Last resort — store raw text so the analyst at least sees something
      save_completed({ "executive_summary" => message["content"].to_s }, response)
    end
  rescue => e
    @analysis.update!(status: "failed", error_message: e.message)
    raise
  end

  private

  # ── HTTP ──────────────────────────────────────────────────────────────────

  def chat(messages:, tools: nil, format: nil)
    body = {
      model:    @model,
      messages: messages,
      stream:   false
    }
    body[:tools]  = tools  if tools
    body[:format] = format if format

    response = HTTParty.post(
      "#{@ollama_url}#{CHAT_PATH}",
      headers: { "Content-Type" => "application/json" },
      body:    body.to_json,
      timeout: 300   # local inference can be slow for larger models
    )

    unless response.success?
      detail = response.parsed_response.is_a?(Hash) ? response.parsed_response["error"] : response.body
      raise "Ollama error (HTTP #{response.code}): #{detail}"
    end

    response.parsed_response
  rescue HTTParty::Error, SocketError, Errno::ECONNREFUSED => e
    raise "Cannot reach Ollama at #{@ollama_url} — is it running? (#{e.class}: #{e.message})"
  end

  # ── Message construction ──────────────────────────────────────────────────

  def build_messages(json_schema_hint: false)
    [
      { role: "system", content: system_prompt(json_schema_hint: json_schema_hint) },
      { role: "user",   content: user_message }
    ]
  end

  def system_prompt(json_schema_hint: false)
    base = <<~PROMPT
      You are a senior threat intelligence analyst specialising in mapping external threat data
      to specific corporate infrastructure profiles.

      You will receive:
        1. A company's known infrastructure (IP ranges, domains, mail servers, nameservers, ASNs, technology stack).
        2. A list of IOCs extracted from a threat intelligence article.

      Your task:
        • Identify which IOCs directly match or threaten the company's infrastructure (DIRECT relevance).
        • Identify IOCs from threat actors/malware that target the company's known technology stack (INDIRECT relevance).
        • Note IOCs from the same campaign even if not directly targeting the company (CONTEXTUAL relevance).
        • Assign a CVSS 3.1 base score to each relevant IOC (attack vector, complexity, privileges, impact).
        • Derive an overall threat level: CRITICAL / HIGH / MEDIUM / LOW / NONE.
        • Recommend concrete, prioritised remediation steps.

      Be precise. Only include truly relevant IOCs — quality over quantity.
    PROMPT

    if json_schema_hint
      base + <<~JSON_HINT

        IMPORTANT: You must respond with ONLY valid JSON matching this exact schema — no markdown, no explanation, no code fences:

        {
          "overall_threat_level": "CRITICAL|HIGH|MEDIUM|LOW|NONE",
          "cvss_base_score": 0.0,
          "executive_summary": "...",
          "threat_actor_context": "...",
          "relevant_iocs": [
            {
              "value": "...",
              "type": "IPv4|Domain|URL|MD5|SHA256|CVE|...",
              "relevance": "DIRECT|INDIRECT|CONTEXTUAL",
              "reason": "...",
              "cvss_score": 0.0
            }
          ],
          "ioc_categories_summary": { "IPv4": "...", "Domains": "..." },
          "recommended_actions": ["...", "..."]
        }
      JSON_HINT
    else
      base + "\n\nCall the submit_threat_assessment function with your complete analysis."
    end
  end

  def user_message
    <<~MSG
      ## Company Infrastructure Profile

      #{@company.infrastructure_summary}

      ---

      ## Threat Intelligence Source

      Article URL:   #{@extraction.url}
      Article Title: #{@extraction.article_title.presence || "(unknown)"}

      ---

      ## Extracted IOCs

      #{build_ioc_section}
    MSG
  end

  def build_ioc_section
    category_labels = {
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

    sections = category_labels.filter_map do |key, label|
      values = (@extraction.iocs[key] || []).first(40) # cap to keep context manageable
      next if values.empty?
      "### #{label} (#{values.length})\n#{values.join("\n")}"
    end

    sections.any? ? sections.join("\n\n") : "_No IOCs were extracted._"
  end

  # ── Response parsing ──────────────────────────────────────────────────────

  # Ollama tool call response shape:
  #   message.tool_calls[0].function.{name, arguments}
  # `arguments` may be a Hash or a JSON string depending on the model.
  def extract_tool_call(message)
    tool_calls = message["tool_calls"] || []
    call = tool_calls.find { |tc| tc.dig("function", "name") == "submit_threat_assessment" }
    return nil unless call

    args = call.dig("function", "arguments")
    args.is_a?(String) ? JSON.parse(args) : args
  rescue JSON::ParseError
    nil
  end

  # Fallback: pull JSON object out of raw text content (handles markdown code fences etc.)
  def extract_json_from_content(content)
    return nil if content.blank?

    # Strip common markdown code fences
    cleaned = content.gsub(/```(?:json)?\s*/i, "").gsub(/```/, "").strip

    # Try the full string first, then find the first {...} block
    candidates = [ cleaned, cleaned[/\{.*\}/m] ].compact.uniq
    candidates.each do |candidate|
      parsed = JSON.parse(candidate)
      return parsed if parsed.is_a?(Hash) && parsed.key?("overall_threat_level")
    rescue JSON::ParseError
      next
    end
    nil
  end

  # ── Persistence ───────────────────────────────────────────────────────────

  def save_completed(assessment, raw_response)
    @analysis.update!(
      status:               "completed",
      assessment:           assessment,
      overall_threat_level: assessment["overall_threat_level"],
      cvss_score:           assessment["cvss_base_score"],
      model_used:           raw_response["model"] || @model,
      input_tokens:         raw_response["prompt_eval_count"],
      output_tokens:        raw_response["eval_count"]
    )
  end
end
