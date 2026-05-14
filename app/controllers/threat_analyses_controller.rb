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
    ThreatAnalysisJob.perform_later(@analysis.id)
    redirect_to threat_analysis_path(@analysis)
  end

  def show
    @analysis = ThreatAnalysis.includes(:company, :ioc_extraction).find(params[:id])
  end

  def destroy
    analysis = ThreatAnalysis.find(params[:id])
    analysis.destroy!
    redirect_to threat_analyses_path, notice: "Analysis deleted."
  end

  private

  def analysis_params
    params.require(:threat_analysis).permit(
      :company_id, :ioc_extraction_id,
      :bridge_url, :ollama_model,
      :bridge_target, :analysis_instructions, :bridge_timeout
    )
  end
end
