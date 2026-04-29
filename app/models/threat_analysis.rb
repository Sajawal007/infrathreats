class ThreatAnalysis < ApplicationRecord
  belongs_to :company
  belongs_to :ioc_extraction

  validates :company,        presence: true
  validates :ioc_extraction, presence: true

  THREAT_LEVELS = %w[CRITICAL HIGH MEDIUM LOW NONE].freeze

  def completed? = status == "completed"
  def failed?    = status == "failed"
  def pending?   = status == "pending"

  # ── Assessment helpers ────────────────────────────────────────────────────

  def executive_summary     = assessment["executive_summary"]
  def relevant_iocs         = assessment["relevant_iocs"]         || []
  def recommended_actions   = assessment["recommended_actions"]   || []
  def threat_actor_context  = assessment["threat_actor_context"]
  def ioc_categories_summary = assessment["ioc_categories_summary"] || {}

  # ── Styling helpers ───────────────────────────────────────────────────────

  def threat_level_badge_class
    case overall_threat_level
    when "CRITICAL" then "badge-error animate-pulse"
    when "HIGH"     then "badge-error"
    when "MEDIUM"   then "badge-warning"
    when "LOW"      then "badge-info"
    else                 "badge-ghost"
    end
  end

  def cvss_color_class
    return "text-base-content/40" if cvss_score.nil?
    case cvss_score
    when 9.0..10.0 then "text-error"
    when 7.0...9.0 then "text-error"
    when 4.0...7.0 then "text-warning"
    when 0.1...4.0 then "text-info"
    else                "text-base-content/40"
    end
  end

  def cvss_label
    return "N/A" if cvss_score.nil?
    case cvss_score
    when 9.0..10.0 then "Critical"
    when 7.0...9.0 then "High"
    when 4.0...7.0 then "Medium"
    when 0.1...4.0 then "Low"
    else                "None"
    end
  end

  def relevance_badge(relevance)
    case relevance&.upcase
    when "DIRECT"      then "badge-error"
    when "INDIRECT"    then "badge-warning"
    when "CONTEXTUAL"  then "badge-info"
    else                    "badge-ghost"
    end
  end
end
