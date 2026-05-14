class CreateScanEvents < ActiveRecord::Migration[8.0]
  def change
    create_table :scan_events do |t|
      t.references :threat_analysis, null: false, foreign_key: true, index: true
      t.string  :event_type, null: false   # start | tool_start | tool_end | final | error
      t.integer :seq                        # tool sequence number (nil for start/final/error)
      t.string  :tool                       # tool name, e.g. bolt__nmap
      t.text    :args                       # tool args string from bridge
      t.string  :status                     # ok | error (tool_end); nil otherwise
      t.text    :result                     # tool output text or final report
      t.integer :ts_ms                      # ms since run started (from bridge)
      t.timestamps
    end
  end
end
