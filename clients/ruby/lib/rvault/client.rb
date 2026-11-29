# frozen_string_literal: true

require 'json'

module Rvault
  # Client of the rvault API. Every request is signed with an SSH key
  # (spec/PROTOCOL.md). A client holds no connection: it can be shared
  # between threads.
  #
  #   client = Rvault::Client.from_config          # RVAULT_URL, RVAULT_KEY...
  #   client.raw("my-service")                     # => the secret
  class Client
    DEFAULT_TIMEOUT = 30

    # @return [URI::HTTP] the server base URL
    attr_reader :url

    # Creates a client with the configuration of the rvault command
    # (Config.load), overridden by options (url:, key:, ca_file:, timeout:,
    # signer:). The ssh-agent socket is env["SSH_AUTH_SOCK"].
    def self.from_config(path = nil, env: ENV, **options)
      config = Config.load(path, env: env)
      key = options.delete(:key) || config.key
      signer = options.delete(:signer) || Signer.load(key, agent_socket: env.fetch('SSH_AUTH_SOCK', nil))
      new(url: config.url, ca_file: config.ca, signer: signer, **options)
    end

    # @param url [String] scheme://host[:port]; plain http only to loopback
    # @param key [String, nil] private key file, "~/" expanded (with
    #   ssh-agent, its .pub selects the agent key); see Signer.load
    # @param ca_file [String, nil] extra trusted CA certificates (PEM)
    # @param timeout [Numeric] seconds, for each request
    # @param signer [#public_key, #sign, nil] replaces key and ssh-agent
    def initialize(url: Config::DEFAULT_URL, key: nil, ca_file: nil, timeout: DEFAULT_TIMEOUT, signer: nil)
      @url = ServerURL.parse(url)
      @signer = signer || Signer.load(Config.expand_home(key))
      @transport = Transport.new(@url, @signer, timeout: timeout, ca_file: Config.expand_home(ca_file))
    end

    # @return [Array<Credential>] all credentials, without their content
    def list
      JSON.parse(request('GET', '/credentials')).map { Credential.from_api(_1) }
    end

    # @param ref [String, Integer] id or name
    # @return [Credential] the credential, with its content
    def get(ref)
      Credential.from_api(JSON.parse(request('GET', Paths.credential(ref))))
    end

    # @param ref [String, Integer] id or name
    # @return [String] the secret alone
    def raw(ref)
      request('GET', Paths.credential(ref, '/raw'))
    end

    # Creates a credential. Without format, the server deduces it from the
    # extension of filename (the file content was read from), else uses txt.
    # @return [Credential]
    def create(name:, content:, description: '', format: '', filename: nil)
      body = { name: name, description: description, format: format, credentials: content }
      body[:filename] = File.basename(filename) if filename
      Credential.from_api(JSON.parse(request('POST', '/credentials', JSON.generate(body))))
    end

    # Replaces every field of the credential id.
    # @return [Credential]
    def update(id, name:, content:, description: '', format: '')
      body = JSON.generate(name: name, description: description, format: format, credentials: content)
      Credential.from_api(JSON.parse(request('PUT', Paths.id(id), body)))
    end

    # Deletes the credential id.
    def delete(id)
      request('DELETE', Paths.id(id))
      nil
    end

    # Sends a signed request.
    # @param path [String] the escaped request URI, e.g. "/by-name/my%20db"
    # @return [String] the body of a 2xx response
    # @raise [APIError] for other responses
    def request(method, path, body = nil)
      @transport.request(method, path, body)
    end

    def inspect
      "#<#{self.class} #{@url} key=#{@signer.public_key.fingerprint}>"
    end
  end
end
