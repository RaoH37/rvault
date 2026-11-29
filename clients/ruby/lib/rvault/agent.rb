# frozen_string_literal: true

require 'socket'

module Rvault
  # A minimal ssh-agent client (draft-miller-ssh-agent): lists keys and signs.
  # Each call opens its own connection, so an Agent can be shared between
  # threads.
  class Agent
    FAILURE = 5
    REQUEST_IDENTITIES = 11
    IDENTITIES_ANSWER = 12
    SIGN_REQUEST = 13
    SIGN_RESPONSE = 14
    MAX_MESSAGE = 256 * 1024

    # @return [String] the agent socket path
    attr_reader :socket_path

    def initialize(socket_path)
      @socket_path = socket_path
    end

    # @return [Array<Keys::PublicKey>] the keys of the agent whose type is
    #   supported
    def keys
      r = Wire::Reader.new(call([REQUEST_IDENTITIES].pack('C'), IDENTITIES_ANSWER))
      Array.new(r.uint32) { [r.string, r.string] }.filter_map do |blob, comment|
        type = Wire::Reader.new(blob).string
        Keys::PublicKey.new(type: type, blob: blob, comment: comment) if Keys::ALLOWED_TYPES.include?(type)
      end
    rescue ArgumentError
      raise AgentError, 'malformed ssh-agent answer'
    end

    # @return [String] the SSH signature of data by key (the private key
    #   never leaves the agent)
    def sign(key, data)
      request = [SIGN_REQUEST].pack('C') + Wire.string(key.blob) + Wire.string(data) + Wire.uint32(0)
      Wire::Reader.new(call(request, SIGN_RESPONSE)).string
    rescue ArgumentError
      raise AgentError, 'malformed ssh-agent answer'
    end

    private

    # Sends request and returns the payload of the answer of type expected.
    def call(request, expected)
      answer = UNIXSocket.open(@socket_path) do |sock|
        sock.write(Wire.string(request))
        read_message(sock)
      end
      type = answer.getbyte(0)
      raise AgentError, 'ssh-agent refused the request' if type == FAILURE
      raise AgentError, "unexpected ssh-agent answer #{type}" unless type == expected

      answer.byteslice(1..)
    rescue SystemCallError, IOError => e
      raise AgentError, "ssh-agent (#{@socket_path}): #{e.message}"
    end

    def read_message(sock)
      length = read(sock, 4).unpack1('N')
      raise AgentError, 'ssh-agent answer too large' if length.zero? || length > MAX_MESSAGE

      read(sock, length)
    end

    def read(sock, count)
      data = sock.read(count)
      raise AgentError, 'ssh-agent closed the connection' if data.nil? || data.bytesize < count

      data.b
    end
  end
end
