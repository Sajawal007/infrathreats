class ThreatAnalysisJob < ApplicationJob
  queue_as :threat_analysis

  # Discard silently if the record was deleted before the job ran.
  discard_on ActiveRecord::RecordNotFound

  def perform(threat_analysis_id)
    analysis = ThreatAnalysis.find(threat_analysis_id)

    # Guard against accidental re-runs (e.g. duplicate enqueue).
    return unless analysis.pending?

    ThreatAnalysisService.new(analysis).call
  end
end
