# frozen_string_literal: true

module Rvault
  # API paths of credentials (spec/PROTOCOL.md, section 5).
  module Paths
    module_function

    # @param ref [String, Integer] an id (all ASCII digits) or a name
    # @param suffix [String] "" or "/raw"
    # @return [String] the request path
    def credential(ref, suffix = '')
      ref = ref.to_s
      return "/credentials/#{ref}#{suffix}" if ref.match?(/\A[0-9]+\z/)

      "/by-name/#{escape_name(ref)}#{suffix}"
    end

    # @return [String] the path of the credential id, for updates and
    #   deletions
    def id(id)
      "/credentials/#{Integer(id)}"
    end

    # Percent-encodes every byte but the unreserved characters
    # (A-Z a-z 0-9 - . _ ~); "." and ".." entirely, since they would be read
    # as path segments.
    def escape_name(name)
      return name.gsub('.', '%2E') if ['.', '..'].include?(name)

      name.b.gsub(/[^A-Za-z0-9\-._~]/n) { format('%%%02X', _1.ord) }
    end
  end
end
