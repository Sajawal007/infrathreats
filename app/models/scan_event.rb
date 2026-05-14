class ScanEvent < ApplicationRecord
  belongs_to :threat_analysis

  TOOL_TYPES = %w[tool_start tool_end].freeze

  scope :tools, -> { where(event_type: TOOL_TYPES).order(:seq, :created_at) }
end
