# frozen_string_literal: true

require 'json'
require 'net/http'
require 'openssl'

module Rvault
  # Sends signed requests (spec/PROTOCOL.md, sections 2 and 3). A new
  # connection is opened for each request: a transport can be shared between
  # threads.
  class Transport
    # Bound on responses: the largest credential plus JSON overhead.
    MAX_RESPONSE = 8 * 1024 * 1024
    METHODS = { 'GET' => Net::HTTP::Get, 'POST' => Net::HTTP::Post, 'PUT' => Net::HTTP::Put,
                'DELETE' => Net::HTTP::Delete }.freeze

    def initialize(url, signer, timeout:, ca_file: nil)
      @url = url
      @signer = signer
      @timeout = timeout
      @cert_store = cert_store(ca_file) if ca_file
    end

    # @param path [String] the escaped request URI
    # @return [String] the body of a 2xx response
    # @raise [APIError] for other responses
    def request(method, path, body = nil)
      raise ArgumentError, "invalid request path #{path.inspect}" unless path.match?(%r{\A/[^\s#]*\z})

      req = build(method, path, body)
      connection.start { |conn| read_response(conn, req) }
    rescue OpenSSL::SSL::SSLError, SystemCallError, IOError, Timeout::Error, SocketError => e
      raise Error, "#{method} #{@url}#{path}: #{e.message}"
    end

    private

    def build(method, path, body)
      klass = METHODS.fetch(method.to_s.upcase) { raise ArgumentError, "unsupported method #{method}" }
      req = klass.new(path)
      req['Host'] = host_header
      req['User-Agent'] = "rvault-ruby/#{VERSION}"
      if body
        req['Content-Type'] = 'application/json'
        req.body = body
      end
      sign(req, klass::METHOD, path, body.to_s)
    end

    def sign(req, method, path, body)
      req['Content-Digest'] = Signature.digest(body)
      request = Signature::Request.new(http_method: method, request_uri: path, host: host_header, body: body)
      req['Authorization'] = Signature.sign_request(@signer, request)
      req
    end

    def host_header
      host = @url.hostname.include?(':') ? "[#{@url.hostname}]" : @url.hostname
      @url.port == @url.default_port ? host : "#{host}:#{@url.port}"
    end

    # No proxy, certificates verified; Net::HTTP never follows redirects.
    def connection
      conn = Net::HTTP.new(@url.hostname, @url.port, nil)
      conn.open_timeout = conn.read_timeout = conn.write_timeout = @timeout
      return conn unless @url.scheme == 'https'

      conn.use_ssl = true
      conn.verify_mode = OpenSSL::SSL::VERIFY_PEER
      conn.min_version = OpenSSL::SSL::TLS1_2_VERSION
      conn.cert_store = @cert_store if @cert_store
      conn
    end

    def read_response(conn, req)
      conn.request(req) do |res|
        data = read_body(res)
        raise APIError.for(res.code.to_i, error_message(data)) unless res.is_a?(Net::HTTPSuccess)

        return data
      end
    end

    def read_body(res)
      data = +''
      res.read_body do |chunk|
        data << chunk
        raise Error, 'response too large' if data.bytesize > MAX_RESPONSE
      end
      data.force_encoding(Encoding::UTF_8)
    end

    def error_message(data)
      message = JSON.parse(data)
      message.is_a?(Hash) ? message['error'] : nil
    rescue JSON::ParserError
      data.strip[0, 200]
    end

    def cert_store(ca_file)
      store = OpenSSL::X509::Store.new
      store.set_default_paths
      store.add_file(ca_file)
      store
    rescue OpenSSL::X509::StoreError => e
      raise ConfigError, "CA file #{ca_file}: #{e.message}"
    end
  end
end
