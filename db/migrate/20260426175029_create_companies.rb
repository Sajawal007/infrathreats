class CreateCompanies < ActiveRecord::Migration[8.0]
  def change
    create_table :companies do |t|
      t.string :name, null: false
      t.text :description

      # Infrastructure fields — stored as newline-separated values
      t.text :ip_ranges      # CIDR blocks, e.g. 10.0.0.0/8
      t.text :domains        # owned domains/subdomains
      t.text :mail_servers   # MX record hostnames
      t.text :nameservers    # authoritative NS records
      t.text :asns           # ASN numbers, e.g. AS12345
      t.text :technologies   # known tech stack / software / OS

      t.timestamps
    end

    add_index :companies, :name, unique: true
  end
end
