class IocEnrichmentJob < ApplicationJob
  queue_as :default

  discard_on ActiveRecord::RecordNotFound

  def perform(extraction_id)
    extraction = IocExtraction.find(extraction_id)
    return if extraction.enriched? # already done (e.g. duplicate enqueue)

    result = IocEnrichmentService.new(extraction).call

    if result.present? && result["iocs"].present?
      extraction.update_columns(enriched_context: result)
    else
      extraction.update_columns(enriched_context: { "error" => "Enrichment returned empty result" })
    end

  rescue => e
    extraction = IocExtraction.find_by(id: extraction_id)
    extraction&.update_columns(enriched_context: { "error" => e.message })
    Rails.logger.error "[IocEnrichmentJob] Failed for extraction #{extraction_id}: #{e.message}"
  end
end
