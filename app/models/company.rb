class Company < ApplicationRecord
  validates :name, presence: true, uniqueness: { case_sensitive: false }

  INFRA_FIELDS = %i[ip_ranges domains mail_servers nameservers asns technologies].freeze

  # Parse a newline-separated text field into a clean array.
  # Used when building Claude prompts.
  INFRA_FIELDS.each do |field|
    define_method(:"#{field}_list") do
      send(field).to_s.split(/\r?\n/).map(&:strip).reject(&:blank?)
    end
  end

  def has_infrastructure?
    INFRA_FIELDS.any? { |f| send(:"#{f}_list").any? } || description.present?
  end

  # Returns a plain-text summary suitable for inclusion in a Claude prompt.
  def infrastructure_summary
    lines = [ "Company: #{name}" ]
    lines << "Description: #{description}" if description.present?
    lines << "IP Ranges: #{ip_ranges_list.join(', ')}"       if ip_ranges_list.any?
    lines << "Domains: #{domains_list.join(', ')}"           if domains_list.any?
    lines << "Mail Servers: #{mail_servers_list.join(', ')}" if mail_servers_list.any?
    lines << "Nameservers: #{nameservers_list.join(', ')}"   if nameservers_list.any?
    lines << "ASNs: #{asns_list.join(', ')}"                 if asns_list.any?
    lines << "Technologies: #{technologies_list.join(', ')}" if technologies_list.any?
    lines.join("\n")
  end

  def total_entries
    INFRA_FIELDS.sum { |f| send(:"#{f}_list").length }
  end
end
