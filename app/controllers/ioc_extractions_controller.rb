class IocExtractionsController < ApplicationController
  def index
    @extractions = IocExtraction.order(created_at: :desc).limit(20)
  end

  def create
    @extraction = IocExtraction.new(url: params.dig(:ioc_extraction, :url)&.strip)

    unless @extraction.valid?
      @extractions = IocExtraction.order(created_at: :desc).limit(20)
      flash.now[:alert] = @extraction.errors.full_messages.to_sentence
      return render :index, status: :unprocessable_entity
    end

    @extraction.save!

    begin
      result = IocExtractorService.new(@extraction.url).call
      @extraction.update!(
        article_title:   result[:title],
        iocs:            result[:iocs],
        article_content: result[:article_content],
        status:          "completed"
      )
      IocEnrichmentJob.perform_later(@extraction.id)
    rescue => e
      @extraction.update!(status: "failed", error_message: e.message)
    end

    redirect_to ioc_extraction_path(@extraction)
  end

  def show
    @extraction = IocExtraction.find(params[:id])
  end

  def destroy
    extraction = IocExtraction.find(params[:id])
    extraction.destroy!
    redirect_to root_path, notice: "Extraction deleted."
  end
end
