class AddOllamaFieldsToThreatAnalyses < ActiveRecord::Migration[8.0]
  def change
    add_column :threat_analyses, :ollama_url,   :string, default: "http://localhost:11434"
    add_column :threat_analyses, :ollama_model, :string, default: "llama3.1:8b"
  end
end
