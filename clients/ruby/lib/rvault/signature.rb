# frozen_string_literal: true

require 'openssl'
require 'securerandom'

module Rvault
  # The request signature of spec/PROTOCOL.md (rvault-sig-v1).
  module Signature
    VERSION = 'rvault-sig-v1'
    NAMESPACE = 'rvault-api'
    HASH_ALGORITHM = 'sha512'
    MAGIC = 'SSHSIG'

    # What is signed of an HTTP request. request_uri is the path and query
    # exactly as sent; host is the Host header.
    Request = Data.define(:http_method, :request_uri, :host, :body)

    # The parameters of the Authorization header, besides the signature.
    Params = Data.define(:key_id, :timestamp, :nonce)

    module_function

    # @return [String] the body digest: "sha-256=:<base64>:"
    def digest(body)
      "sha-256=:#{[OpenSSL::Digest::SHA256.digest(body.to_s.b)].pack('m0')}:"
    end

    # Lower-cases a Host header value and strips its port, IPv6 brackets
    # and trailing dot.
    def normalize_host(host)
      host = host.to_s
      if (m = host.match(/\A\[([^\]]*)\]:[^:]*\z/) || host.match(/\A([^:\[\]]*):[^:]*\z/))
        host = m[1]
      end
      host.gsub(/\A\[+|\]+\z/, '').delete_suffix('.').downcase
    end

    # @param request [Request]
    # @param params [Params]
    # @return [String] the string to sign
    def canonical(request, params)
      [VERSION, request.http_method.to_s.upcase, request.request_uri, normalize_host(request.host),
       params.timestamp.to_s, params.nonce, params.key_id, digest(request.body)].join("\n")
    end

    # @return [String] what the key signs: the SSHSIG pre-image of message
    def signed_data(message)
      MAGIC + Wire.string(NAMESPACE) + Wire.string('') + Wire.string(HASH_ALGORITHM) +
        Wire.string(OpenSSL::Digest::SHA512.digest(message.b))
    end

    # @return [String] the binary SSHSIG blob of message signed by signer
    def sshsig(signer, message)
      MAGIC + Wire.uint32(1) + Wire.string(signer.public_key.blob) + Wire.string(NAMESPACE) + Wire.string('') +
        Wire.string(HASH_ALGORITHM) + Wire.string(signer.sign(signed_data(message)))
    end

    # @return [String] the Authorization header value
    def authorization(params, signature)
      %(Signature keyid="#{params.key_id}", ts="#{params.timestamp}", nonce="#{params.nonce}", ) +
        %(sig="#{[signature].pack('m0')}")
    end

    # @return [String] a random nonce (24 characters, base64url)
    def new_nonce
      SecureRandom.urlsafe_base64(18)
    end

    # Signs request with signer (a key file or ssh-agent).
    # @return [String] the Authorization header value
    def sign_request(signer, request, timestamp: Time.now.to_i, nonce: new_nonce)
      params = Params.new(key_id: signer.public_key.fingerprint, timestamp: timestamp, nonce: nonce)
      authorization(params, sshsig(signer, canonical(request, params)))
    end
  end
end
