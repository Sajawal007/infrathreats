require "nokogiri"

class IocExtractorService
  # Regex patterns for each IOC type
  IPV4_PATTERN    = /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/
  IPV6_PATTERN    = /\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b|
                     \b(?:[0-9a-fA-F]{1,4}:){1,7}:\b|
                     \b::(?:[0-9a-fA-F]{1,4}:){0,6}[0-9a-fA-F]{1,4}\b|
                     \b(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}\b/x
  URL_PATTERN     = %r{https?://[^\s<>"'\)\]\},]+}i
  MD5_PATTERN     = /\b[0-9a-fA-F]{32}\b/
  SHA1_PATTERN    = /\b[0-9a-fA-F]{40}\b/
  SHA256_PATTERN  = /\b[0-9a-fA-F]{64}\b/
  EMAIL_PATTERN   = /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/
  CVE_PATTERN     = /CVE-\d{4}-\d{4,7}/i
  REG_KEY_PATTERN = /\b(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|
                      HKEY_USERS|HKEY_CURRENT_CONFIG|HKLM|HKCU|HKCR|HKU|HKCC)
                      \\[^\s"<>\r\n]+/xi
  WIN_PATH_PATTERN = /\b(?:[A-Za-z]:|%[A-Za-z_]+%?)\\(?:[^\\\/:*?"<>|\r\n\s]+\\)*[^\\\/:*?"<>|\r\n\s]+/
  UNIX_PATH_PATTERN = /\/(?:[a-zA-Z0-9._\-]+\/)+[a-zA-Z0-9._\-]+/
  BITCOIN_PATTERN  = /\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-zA-HJ-NP-Z0-9]{6,87})\b/
  MAC_PATTERN      = /\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b/

  # TLD list for domain matching — keeps false positives low
  COMMON_TLDS = %w[
    com net org io gov mil edu int info biz xyz tech co uk de fr ru cn jp kr au br
    in me tv cc us eu ch nl se no fi dk be at pl cz sk hu ro bg hr rs si lt lv ee
    is mt cy lu li mc sm ad va gi gg je im vi pr gu as mp fm mh pw ki nu tk nr nz
    za eg ng ke gh tz ug rw mz zm zw bw na sz ls mw mg mu sc km dj so er et sd ly
    tn dz ma mr ml ne bf gn gw sl lr ci tg bj cm td cf cg cd ga gq st ao onion app
    dev cloud aws azure gcp local corp internal
  ].freeze

  DOMAIN_PATTERN = /
    \b
    (?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+
    (?:#{COMMON_TLDS.join("|")})
    \b
  /xi

  def initialize(url)
    @url = url
  end

  def call
    html  = fetch_content(@url)
    text, title = parse_html(html)
    text  = refang(text)
    iocs  = extract_iocs(text)
    { title: title, iocs: iocs, article_content: text }
  end

  private

  # ── HTTP fetching ──────────────────────────────────────────────────────────

  def fetch_content(url, redirect_limit = 5)
    raise "Too many redirects" if redirect_limit.zero?

    response = HTTParty.get(
      url,
      follow_redirects: true,
      limit: redirect_limit,
      timeout: 15,
      headers: {
        "User-Agent"      => "Mozilla/5.0 (compatible; ThreatIntelBot/1.0)",
        "Accept"          => "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language" => "en-US,en;q=0.5"
      }
    )

    raise "HTTP #{response.code}: server returned an error" unless response.success?

    response.body
  end

  # ── HTML → plain text ─────────────────────────────────────────────────────

  def parse_html(html)
    doc = Nokogiri::HTML(html)

    # Remove noise nodes
    doc.css("script, style, nav, footer, header, aside, noscript, iframe, [aria-hidden='true']").remove

    title = doc.at("title")&.text&.strip ||
            doc.at("h1")&.text&.strip     ||
            "Untitled"

    # Prefer article/main content if available
    body_node = doc.at("article") || doc.at("main") || doc.at("body") || doc
    text = body_node.text.gsub(/[[:space:]]+/, " ").strip

    [ text, title ]
  end

  # ── Refanging ─────────────────────────────────────────────────────────────
  # Many threat-intel articles defang IOCs (e.g. "evil[.]com") for safety.
  # This reverses common defanging conventions before running patterns.

  def refang(text)
    text
      .gsub(/hxxps?:\/\//i)  { |m| m.gsub(/hxxp/i, "http") }   # hxxp:// → http://, hxxps:// → https://
      .gsub(/\[\.\]/, ".")
      .gsub(/\(\.\)/, ".")
      .gsub(/\[:\]/, ":")
      .gsub(/\s*\[@\]\s*/, "@")
      .gsub(/\s*\(at\)\s*/i, "@")
      .gsub(/\s*AT\s+SIGN\s*/i, "@")
  end

  # ── IOC Extraction ────────────────────────────────────────────────────────

  def extract_iocs(text)
    # Extract URLs first (highest priority — avoids double-counting domains/IPs in URLs)
    urls = text.scan(URL_PATTERN).map(&:strip).map { |u| u.gsub(/[.,;:!?)\]}>'"]+\z/, "") }.uniq.sort

    # Strip URLs from text before extracting other types to reduce false positives
    clean_text = text.gsub(URL_PATTERN, " ")

    # Hashes: longest first to avoid subsets matching shorter patterns
    sha256 = text.scan(SHA256_PATTERN).map(&:downcase).uniq.sort
    text_no_sha256 = text.gsub(SHA256_PATTERN, " " * 64)
    sha1 = text_no_sha256.scan(SHA1_PATTERN).map(&:downcase).uniq.sort
    text_no_sha = text_no_sha256.gsub(SHA1_PATTERN, " " * 40)
    md5 = text_no_sha.scan(MD5_PATTERN).map(&:downcase).uniq.sort

    # Extract emails, then strip them from text before domain extraction
    emails = clean_text.scan(EMAIL_PATTERN).map(&:downcase).uniq.sort
    email_domains = emails.map { |e| e.split("@").last }
    text_no_emails = clean_text.gsub(EMAIL_PATTERN, " ")

    # Domains — exclude anything already identified as part of an email
    raw_domains = text_no_emails.scan(DOMAIN_PATTERN).map(&:downcase).uniq.sort
    domains = raw_domains.reject { |d| email_domains.include?(d) }

    {
      "ipv4"              => clean_text.scan(IPV4_PATTERN).uniq.sort,
      "ipv6"              => clean_text.scan(IPV6_PATTERN).map(&:downcase).uniq.sort,
      "domains"           => domains,
      "urls"              => urls,
      "emails"            => emails,
      "cves"              => text.scan(CVE_PATTERN).map(&:upcase).uniq.sort,
      "md5"               => md5,
      "sha1"              => sha1,
      "sha256"            => sha256,
      "registry_keys"     => text.scan(REG_KEY_PATTERN).uniq.sort,
      "file_paths_windows"=> text.scan(WIN_PATH_PATTERN).map { |p| p.gsub(/[.,;:!?)\]}>'"]+\z/, "") }.uniq.sort,
      "file_paths_unix"   => clean_text.scan(UNIX_PATH_PATTERN).reject { |p| p.start_with?("//") }.map { |p| p.gsub(/[.,;:!?)\]}>'"]+\z/, "") }.uniq.sort,
      "bitcoin_addresses" => text.scan(BITCOIN_PATTERN).uniq.sort,
      "mac_addresses"     => text.scan(MAC_PATTERN).map(&:upcase).uniq.sort
    }.transform_values { |v| v.reject(&:blank?) }
  end
end
