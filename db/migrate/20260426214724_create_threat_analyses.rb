class CreateThreatAnalyses < ActiveRecord::Migration[8.0]
  def change
    create_table :threat_analyses do |t|
      t.references :company,        null: false, foreign_key: true
      t.references :ioc_extraction, null: false, foreign_key: true

      t.string  :status,              null: false, default: "pending"
      t.string  :mcp_server_url

      # Claude response (parsed from tool call — stored as JSONB)
      t.jsonb   :assessment,          null: false, default: {}

      # Top-level fields mirrored for quick querying
      t.string  :overall_threat_level
      t.decimal :cvss_score,          precision: 3, scale: 1

      # API usage metadata
      t.string  :model_used
      t.integer :input_tokens
      t.integer :output_tokens
      t.text    :error_message

      t.timestamps
    end

    add_index :threat_analyses, :status
    add_index :threat_analyses, :overall_threat_level
    add_index :threat_analyses, :created_at
  end
end
