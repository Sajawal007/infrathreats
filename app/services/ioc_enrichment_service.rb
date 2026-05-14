class IocEnrichmentService
  OLLAMA_CHAT_PATH   = "/api/chat"
  DEFAULT_OLLAMA_URL = "http://localhost:11434"
  DEFAULT_MODEL      = "qwen2.5:7b-bolt"

  # ── Tool schema ────────────────────────────────────────────────────────────
  ENRICHMENT_TOOL = {
    type: "function",
    function: {
      name: "submit_ioc_enrichment",
      description: "Submit structured enrichment for IOCs found in a threat intelligence article.",
      parameters: {
        type: "object",
        required: %w[article_summary iocs],
        properties: {
          article_summary: {
            type: "string",
            description: "3–5 sentence plain-language summary: what happened, who did it, what was targeted."
          },
          threat_actor: {
            type: "string",
            description: "Threat actor / group name if identifiable (e.g. APT29, Lazarus). Empty string if unknown."
          },
          campaign: {
            type: "string",
            description: "Campaign or operation name if mentioned. Empty string if unknown."
          },
          attack_phases: {
            type: "array",
            description: "MITRE ATT&CK phases observed (e.g. Initial Access, Lateral Movement, Exfiltration).",
            items: { type: "string" }
          },
          iocs: {
            type: "array",
            description: "Every IOC from the article enriched with context from the narrative.",
            items: {
              type: "object",
              required: %w[value type role context severity],
              properties: {
                value:   { type: "string" },
                type:    { type: "string", description: "IPv4 | Domain | URL | MD5 | SHA256 | CVE | Email | Software | Version | VulnerabilityType | Component | Vendor | ThreatActor | MalwareFamily | etc." },
                role:    { type: "string", description: "C2 server | payload delivery | phishing | lateral movement | exfiltration | dropper | scanner | unknown" },
                context: { type: "string", description: "One sentence from the article explaining how this IOC was used." },
                severity: {
                  type: "string",
                  enum: %w[critical high medium low],
                  description: "Severity based on role and article context."
                },
                suggested_tools: {
                  type: "array",
                  description: "MCP tools most relevant for this IOC. Choose from: nmap, nuclei, httpx, whois, dns_lookup, asn_lookup, ip_geolocation, port_scan, banner_grab, tech_detect, cve_check, hash_check, reputation_lookup",
                  items: { type: "string" }
                }
              }
            }
          },
          recommended_focus: {
            type: "string",
            description: "Key things to verify in a target company's infrastructure given this article (1–3 sentences)."
          }
        }
      }
    }
  }.freeze

  def initialize(extraction)
    @extraction = extraction
    @ollama_url = ENV.fetch("OLLAMA_URL", DEFAULT_OLLAMA_URL)
    @model      = ENV.fetch("OLLAMA_MODEL", DEFAULT_MODEL)
  end

  def call
    messages = [
      { role: "system", content: system_prompt },
      { role: "user",   content: user_message }
    ]

    # Pass 1 — tool call
    response = ollama_chat(messages: messages, tools: [ ENRICHMENT_TOOL ])
    message  = response["message"] || {}
    result   = extract_tool_call(message)

    # Pass 2 — JSON format fallback
    if result.nil?
      Rails.logger.info "[IocEnrichment] Tool call not returned; retrying with JSON format mode"
      fallback = [
        { role: "system", content: system_prompt + "\n\nRespond with ONLY valid JSON — no markdown, no explanation." },
        { role: "user",   content: user_message }
      ]
      response = ollama_chat(messages: fallback, format: "json")
      message  = response["message"] || {}
      result   = extract_json(message["content"])
    end

    result || {}
  end

  private

  def system_prompt
    if no_regex_iocs?
      <<~PROMPT
        You are a senior threat intelligence analyst. You will be given a threat intelligence
        article — a vulnerability advisory, security bulletin, or similar report — that
        contains NO machine-extracted IOCs (no IPs, domains, hashes, etc. found by regex).

        Your job is to READ the article carefully and FORMULATE indicators from its content.
        Extract every actionable indicator you can find, including:

        - CVE identifiers (look for patterns like "CVE-2024-XXXX", "vulnerability CVE 2024",
          "identified as CVE", etc. — even if slightly non-standard formatting tripped the regex)
        - Affected software + version strings  (e.g. "PostgreSQL < 16.4", "Apache Log4j 2.x")
        - Vulnerable components or libraries  (type: "Software" or "Component")
        - Affected vendors / products  (type: "Vendor")
        - Exploit technique or vulnerability class  (type: "VulnerabilityType",
          e.g. "SQL injection authentication bypass", "heap buffer overflow")
        - Any payload strings, file names, or paths explicitly mentioned
        - Any threat actor names, malware families, or campaign names

        For each formulated indicator assign:
        - role: what it represents (affected software | vulnerability class | threat actor | etc.)
        - context: one sentence from the article explaining why it matters
        - severity: critical / high / medium / low  (based on CVSS or article language)
        - suggested_tools: which MCP tools are most relevant
          (cve_check, tech_detect, version_check, nuclei, nmap, httpx, whois,
          dns_lookup, hash_check, reputation_lookup)

        Also produce:
        - A 3–5 sentence summary of the vulnerability / campaign
        - Threat actor and campaign attribution if mentioned
        - MITRE ATT&CK phases if identifiable
        - Key recommended focus for a defender

        IMPORTANT: You MUST call submit_ioc_enrichment even if the article only discusses
        a single CVE — that CVE plus the affected software are your indicators.
        Quality over quantity. Never leave the iocs array empty if the article has
        any exploitable vulnerability information.
      PROMPT
    else
      <<~PROMPT
        You are a senior threat intelligence analyst. You will be given a threat intelligence
        article and a list of IOCs (Indicators of Compromise) extracted from it by regex.

        Your job is to read the article carefully and for each IOC provide:
        - Its role in the attack (C2 server, payload delivery, phishing domain, dropper, etc.)
        - A single sentence of context from the article explaining how it was used
        - A severity rating: critical / high / medium / low
        - Which penetration-testing MCP tools are most relevant for this IOC
          (nmap, nuclei, httpx, whois, dns_lookup, asn_lookup, ip_geolocation,
          port_scan, banner_grab, tech_detect, cve_check, hash_check, reputation_lookup)

        Also produce:
        - A 3–5 sentence summary of the attack / campaign
        - Threat actor and campaign attribution if mentioned
        - MITRE ATT&CK phases observed
        - Key recommended focus for a defender

        Only include IOCs that actually appear in the article. Quality over quantity.
        Always call submit_ioc_enrichment with your complete analysis.
      PROMPT
    end
  end

  def user_message
    # Truncate article to 8 000 chars — enough context, keeps prompt manageable
    content  = @extraction.article_content.to_s.slice(0, 8_000)
    ioc_list = build_ioc_list

    if no_regex_iocs?
      <<~MSG
        ## Article URL
        #{@extraction.url}

        ## Article Content
        #{content.presence || "(article text not available)"}

        ---

        No IOCs were found by regex in this article. Read the article carefully and
        call submit_ioc_enrichment with every indicator you can formulate from the text
        (CVEs, affected software/versions, vulnerability types, threat actors, etc.).
      MSG
    else
      <<~MSG
        ## Article URL
        #{@extraction.url}

        ## Article Content
        #{content.presence || "(article text not available — use IOC list only)"}

        ## IOCs Extracted by Regex
        #{ioc_list}

        ---

        Read the article and call submit_ioc_enrichment with structured enrichment for
        every IOC. Use the article narrative to determine each IOC's role, context,
        severity, and which tools to run against it.
      MSG
    end
  end

  def build_ioc_list
    labels = {
      "ipv4" => "IPv4", "ipv6" => "IPv6", "domains" => "Domains",
      "urls" => "URLs", "emails" => "Emails", "cves" => "CVEs",
      "md5" => "MD5", "sha1" => "SHA1", "sha256" => "SHA256"
    }
    sections = labels.filter_map do |key, label|
      vals = (@extraction.iocs[key] || []).first(20)
      next if vals.empty?
      "#{label}: #{vals.join(', ')}"
    end
    sections.any? ? sections.join("\n") : "(no IOCs)"
  end

  def no_regex_iocs?
    @extraction.total_ioc_count == 0
  end

  def ollama_chat(messages:, tools: nil, format: nil)
    body = { model: @model, messages: messages, stream: false }
    body[:tools]  = tools  if tools
    body[:format] = format if format

    response = HTTParty.post(
      "#{@ollama_url}#{OLLAMA_CHAT_PATH}",
      headers: { "Content-Type" => "application/json" },
      body:    body.to_json,
      timeout: 180
    )

    unless response.success?
      detail = response.parsed_response.is_a?(Hash) ? response.parsed_response["error"] : response.body
      raise "Ollama error (HTTP #{response.code}): #{detail}"
    end

    response.parsed_response

  rescue HTTParty::Error, SocketError, Errno::ECONNREFUSED => e
    raise "Cannot reach Ollama at #{@ollama_url} — is Ollama running? (#{e.message})"
  end

  def extract_tool_call(message)
    tool_calls = message["tool_calls"] || []
    call = tool_calls.find { |tc| tc.dig("function", "name") == "submit_ioc_enrichment" }
    return nil unless call

    args = call.dig("function", "arguments")
    args.is_a?(String) ? JSON.parse(args) : args
  rescue JSON::ParseError
    nil
  end

  def extract_json(content)
    return nil if content.blank?
    cleaned = content.gsub(/```(?:json)?\s*/i, "").gsub(/```/, "").strip
    [ cleaned, cleaned[/\{.*\}/m] ].compact.uniq.each do |candidate|
      parsed = JSON.parse(candidate)
      return parsed if parsed.is_a?(Hash) && parsed.key?("iocs")
    rescue JSON::ParseError
      next
    end
    nil
  end
end
