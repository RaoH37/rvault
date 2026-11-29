# frozen_string_literal: true

module Rvault
  # Base class of the errors raised by this library.
  class Error < StandardError; end

  # Invalid client configuration (URL, configuration file...).
  class ConfigError < Error; end

  # The signing key cannot be loaded.
  class KeyLoadError < Error; end

  # ssh-agent failed or refused to sign.
  class AgentError < Error; end

  # A non-2xx response of the server.
  class APIError < Error
    # @return [Integer] the HTTP status
    attr_reader :status

    # Returns the error class matching an HTTP status.
    def self.for(status, message)
      klass = case status
              when 401 then UnauthorizedError
              when 403 then ForbiddenError
              when 404 then NotFoundError
              else APIError
              end
      klass.new(status, message)
    end

    def initialize(status, message = nil)
      @status = status
      text = message.to_s.empty? ? "HTTP #{status}" : message
      if status == 401
        text = 'authentication failed (is the key registered, not revoked nor expired, and the clock on time?)'
      end
      super("#{status}: #{text}")
    end
  end

  # 404: no credential with this id or name.
  class NotFoundError < APIError; end

  # 401: the signature was refused (the server logs the reason).
  class UnauthorizedError < APIError; end

  # 403: the key is read-only (or the Host header was refused).
  class ForbiddenError < APIError; end
end
