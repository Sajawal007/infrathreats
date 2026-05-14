class AddProgressLogToThreatAnalyses < ActiveRecord::Migration[8.0]
  def change
    add_column :threat_analyses, :progress_log, :jsonb, null: false, default: []
  end
end
