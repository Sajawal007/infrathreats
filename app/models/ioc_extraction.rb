class IocExtraction < ApplicationRecord
  has_many :threat_analyses, dependent: :destroy

  validates :url, presence: true, format: {
    with: /\Ahttps?:\/\/.+/i,
    message: "must be a valid HTTP or HTTPS URL"
  }

  STATUSES = %w[pending completed failed].freeze

  def completed?          = status == "completed"
  def failed?             = status == "failed"
  def enriched?           = enriched_context["iocs"].present?
  def enrichment_failed?  = enriched_context["error"].present?
  def enrichment_pending? = completed? && !enriched? && !enrichment_failed?

  # True when enrichment produced IOCs but regex found none —
  # all IOCs in the enriched card are LLM-derived from article context.
  def llm_iocs_only?      = enriched? && total_ioc_count == 0

  def total_ioc_count
    return 0 unless iocs.present?
    iocs.values.sum { |v| v.is_a?(Array) ? v.length : 0 }
  end

  def ioc_categories
    {
      "IPv4 Addresses"     => { key: "ipv4",                color: "badge-error" },
      "IPv6 Addresses"     => { key: "ipv6",                color: "badge-warning" },
      "Domains"            => { key: "domains",             color: "badge-warning" },
      "URLs"               => { key: "urls",                color: "badge-info" },
      "Email Addresses"    => { key: "emails",              color: "badge-secondary" },
      "CVEs"               => { key: "cves",                color: "badge-error" },
      "MD5 Hashes"         => { key: "md5",                 color: "badge-success" },
      "SHA1 Hashes"        => { key: "sha1",                color: "badge-success" },
      "SHA256 Hashes"      => { key: "sha256",              color: "badge-success" },
      "Registry Keys"      => { key: "registry_keys",       color: "badge-accent" },
      "Windows File Paths" => { key: "file_paths_windows",  color: "badge-neutral" },
      "Unix File Paths"    => { key: "file_paths_unix",     color: "badge-neutral" },
      "Bitcoin Addresses"  => { key: "bitcoin_addresses",   color: "badge-warning" },
      "MAC Addresses"      => { key: "mac_addresses",       color: "badge-primary" }
    }
  end
end
