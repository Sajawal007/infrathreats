class ThreatAnalysesController < ApplicationController
  def index
    @analyses = ThreatAnalysis.includes(:company, :ioc_extraction)
                              .order(created_at: :desc)
                              .limit(30)
  end

  def new
    @analysis   = ThreatAnalysis.new
    @companies  = Company.order(:name)
    @extractions = IocExtraction.where(status: "completed")
                                .order(created_at: :desc)
                                .limit(50)
  end

  def create
    @analysis = ThreatAnalysis.new(analysis_params)

    unless @analysis.valid?
      @companies   = Company.order(:name)
      @extractions = IocExtraction.where(status: "completed").order(created_at: :desc).limit(50)
      return render :new, status: :unprocessable_entity
    end

    @analysis.save!

    begin
      ThreatAnalysisService.new(@analysis).call
    rescue => e
      # Error already persisted by the service; show results page which handles failed state
    end

    redirect_to threat_analysis_path(@analysis)
  end

  def show
    @analysis = ThreatAnalysis.includes(:company, :ioc_extraction).find(params[:id])
  end

  private

  def analysis_params
    params.require(:threat_analysis).permit(:company_id, :ioc_extraction_id, :ollama_url, :ollama_model)
  end
end
