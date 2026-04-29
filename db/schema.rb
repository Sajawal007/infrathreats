# This file is auto-generated from the current state of the database. Instead
# of editing this file, please use the migrations feature of Active Record to
# incrementally modify your database, and then regenerate this schema definition.
#
# This file is the source Rails uses to define your schema when running `bin/rails
# db:schema:load`. When creating a new database, `bin/rails db:schema:load` tends to
# be faster and is potentially less error prone than running all of your
# migrations from scratch. Old migrations may fail to apply correctly if those
# migrations use external dependencies or application code.
#
# It's strongly recommended that you check this file into your version control system.

ActiveRecord::Schema[8.0].define(version: 2026_04_29_100528) do
  # These are extensions that must be enabled in order to support this database
  enable_extension "pg_catalog.plpgsql"

  create_table "companies", force: :cascade do |t|
    t.string "name", null: false
    t.text "description"
    t.text "ip_ranges"
    t.text "domains"
    t.text "mail_servers"
    t.text "nameservers"
    t.text "asns"
    t.text "technologies"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["name"], name: "index_companies_on_name", unique: true
  end

  create_table "ioc_extractions", force: :cascade do |t|
    t.string "url", null: false
    t.string "article_title"
    t.string "status", default: "pending", null: false
    t.jsonb "iocs", default: {}, null: false
    t.text "error_message"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.index ["created_at"], name: "index_ioc_extractions_on_created_at"
    t.index ["status"], name: "index_ioc_extractions_on_status"
  end

  create_table "threat_analyses", force: :cascade do |t|
    t.bigint "company_id", null: false
    t.bigint "ioc_extraction_id", null: false
    t.string "status", default: "pending", null: false
    t.string "mcp_server_url"
    t.jsonb "assessment", default: {}, null: false
    t.string "overall_threat_level"
    t.decimal "cvss_score", precision: 3, scale: 1
    t.string "model_used"
    t.integer "input_tokens"
    t.integer "output_tokens"
    t.text "error_message"
    t.datetime "created_at", null: false
    t.datetime "updated_at", null: false
    t.string "ollama_url", default: "http://localhost:11434"
    t.string "ollama_model", default: "llama3.1:8b"
    t.index ["company_id"], name: "index_threat_analyses_on_company_id"
    t.index ["created_at"], name: "index_threat_analyses_on_created_at"
    t.index ["ioc_extraction_id"], name: "index_threat_analyses_on_ioc_extraction_id"
    t.index ["overall_threat_level"], name: "index_threat_analyses_on_overall_threat_level"
    t.index ["status"], name: "index_threat_analyses_on_status"
  end

  add_foreign_key "threat_analyses", "companies"
  add_foreign_key "threat_analyses", "ioc_extractions"
end
