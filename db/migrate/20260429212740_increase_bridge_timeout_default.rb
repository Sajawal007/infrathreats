class IncreaseBridgeTimeoutDefault < ActiveRecord::Migration[8.0]
  def change
    change_column_default :threat_analyses, :bridge_timeout, from: 300, to: 600
  end
end
