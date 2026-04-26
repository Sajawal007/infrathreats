class CreateIocExtractions < ActiveRecord::Migration[8.0]
  def change
    create_table :ioc_extractions do |t|
      t.string :url, null: false
      t.string :article_title
      t.string :status, null: false, default: "pending"
      t.jsonb :iocs, null: false, default: {}
      t.text :error_message

      t.timestamps
    end

    add_index :ioc_extractions, :created_at
    add_index :ioc_extractions, :status
  end
end
