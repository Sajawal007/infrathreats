class AddBridgeFieldsToThreatAnalyses < ActiveRecord::Migration[8.0]
  def change
    # Rename ollama_url → bridge_url and update its default
    rename_column :threat_analyses, :ollama_url, :bridge_url
    change_column_default :threat_analyses, :bridge_url,
                          from: "http://localhost:11434",
                          to:   "http://localhost:8080"

    # Default model to match the bridge's naming convention
    change_column_default :threat_analyses, :ollama_model,
                          from: "llama3.1:8b",
                          to:   "qwen2.5:7b-bolt"

    # Bridge-specific request fields
    add_column :threat_analyses, :bridge_target,          :string
    add_column :threat_analyses, :analysis_instructions,  :text
    add_column :threat_analyses, :bridge_timeout,         :integer, default: 300
  end
end
