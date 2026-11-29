# frozen_string_literal: true

require 'ipaddr'
require 'uri'

module Rvault
  # Validation of the server URL (spec/PROTOCOL.md, section 2).
  module ServerURL
    module_function

    # @return [URI::HTTP] the URL, without trailing slash
    # @raise [ConfigError] if it is not scheme://host[:port], or plain http
    #   to a host other than loopback
    def parse(url)
      uri = URI.parse(url.to_s)
      check_form(uri, url)
      check_scheme(uri)
      uri.path = ''
      uri
    rescue URI::InvalidURIError => e
      raise ConfigError, "invalid server URL #{url.inspect}: #{e.message}"
    end

    def check_form(uri, url)
      raise ConfigError, "invalid server URL #{url.inspect}: expected http(s)://host[:port]" unless http_with_host?(uri)
      return if uri.userinfo.nil? && uri.query.nil? && uri.fragment.nil? && ['', '/'].include?(uri.path)

      raise ConfigError, "invalid server URL #{url.inspect}: expected scheme://host[:port], without path"
    end

    def http_with_host?(uri)
      uri.is_a?(URI::HTTP) && !uri.host.to_s.empty?
    end

    def check_scheme(uri)
      return unless uri.scheme == 'http' && !loopback?(uri.hostname)

      raise ConfigError, "refusing plain HTTP to #{uri.hostname}: secrets would travel in clear text, use https"
    end

    def loopback?(host)
      host.casecmp?('localhost') || IPAddr.new(host).loopback?
    rescue IPAddr::Error
      false
    end
  end
end
