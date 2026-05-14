class AddArticleContentAndEnrichedContextToIocExtractions < ActiveRecord::Migration[8.0]
  def change
    add_column :ioc_extractions, :article_content, :text
    add_column :ioc_extractions, :enriched_context, :jsonb, null: false, default: {}
  end
end
