class BoltBridge
  ENDPOINT = ENV.fetch("BOLT_BRIDGE_URL", "http://localhost:8080")

  # Synchronous call — waits for the full response before returning.
  # Returns the parsed JSON body.
  def self.scan(**body)
    conn = Faraday.new(url: ENDPOINT) do |f|
      f.request  :json
      f.response :json
    end
    response = conn.post("/scan", body.compact) do |req|
      req.options.timeout = (body[:timeout] || 900) + 30
    end
    response.body
  end

  # Streaming call — yields each parsed NDJSON event to the caller's block
  # as it arrives. The block runs synchronously inside the HTTP read loop;
  # one DB write per event is fine, heavier work should be deferred.
  #
  # Usage:
  #   BoltBridge.scan_stream(target: "...", timeout: 900) do |event|
  #     # event is a Hash, e.g. {"type"=>"tool_start","seq"=>1,"tool"=>"bolt__nmap",...}
  #   end
  def self.scan_stream(**body, &on_event)
    buf  = +""
    conn = Faraday.new(url: ENDPOINT)

    conn.post("/scan/stream") do |req|
      req.headers["Content-Type"] = "application/json"
      req.body = body.compact.to_json
      req.options.timeout = (body[:timeout] || 900) + 30

      req.options.on_data = proc do |chunk, _received_bytes|
        buf << chunk
        while (idx = buf.index("\n"))
          line = buf.slice!(0..idx).strip
          next if line.empty?
          begin
            on_event.call(JSON.parse(line))
          rescue JSON::ParserError
            # Partial / malformed line — skip; buffer accumulation handles splits
          end
        end
      end
    end

    # Flush any remaining buffered content (stream closed without trailing newline)
    line = buf.strip
    if line.present?
      begin
        on_event.call(JSON.parse(line))
      rescue JSON::ParserError
        # ignore
      end
    end
  end
end
