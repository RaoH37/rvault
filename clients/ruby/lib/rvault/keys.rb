# frozen_string_literal: true

require 'openssl'

module Rvault
  # OpenSSH public and private keys.
  module Keys
    # Key types accepted by the server.
    ALLOWED_TYPES = %w[ssh-ed25519 sk-ssh-ed25519@openssh.com].freeze

    # An OpenSSH public key.
    PublicKey = Data.define(:type, :blob, :comment) do
      # Parses an authorized_keys line: "ssh-ed25519 AAAA... comment".
      def self.parse(line)
        type, data, comment = line.to_s.strip.split(/\s+/, 3)
        raise KeyLoadError, 'not an OpenSSH public key' if data.nil?

        blob = data.unpack1('m0')
        raise KeyLoadError, 'malformed public key' unless Wire::Reader.new(blob).string == type
        unless ALLOWED_TYPES.include?(type)
          raise KeyLoadError, "key type #{type} is not supported (use #{ALLOWED_TYPES.join(' or ')})"
        end

        new(type: type, blob: blob, comment: comment.to_s)
      rescue ArgumentError
        raise KeyLoadError, 'malformed public key'
      end

      # Reads a .pub file.
      def self.read(path)
        parse(File.read(path))
      rescue SystemCallError => e
        raise KeyLoadError, "read public key: #{e.message}"
      end

      # @return [String] "SHA256:..." as printed by ssh-keygen -l
      def fingerprint
        "SHA256:#{[OpenSSL::Digest::SHA256.digest(blob)].pack('m0').delete('=')}"
      end

      # Keys are equal when their blobs are: the comment does not count.
      def ==(other)
        other.is_a?(PublicKey) && other.blob == blob
      end
      alias_method :eql?, :==

      def hash
        blob.hash
      end
    end

    # An unencrypted Ed25519 private key, which signs locally.
    class Ed25519Key
      # @return [PublicKey]
      attr_reader :public_key

      # Builds a key from its 32-byte seed.
      def self.from_seed(seed, comment: '')
        pkey = OpenSSL::PKey.new_raw_private_key('ED25519', seed.b)
        new(pkey, comment)
      end

      # Reads an OpenSSH private key file.
      def self.read(path)
        parse(File.read(path), path: path)
      rescue SystemCallError => e
        raise KeyLoadError, "read private key: #{e.message}"
      end

      # Parses an OpenSSH private key ("-----BEGIN OPENSSH PRIVATE KEY-----").
      # Encrypted keys and FIDO keys cannot be used directly: load them in
      # ssh-agent.
      def self.parse(pem, path: 'the key')
        seed, comment, pub = OpenSSHFormat.new(pem, path).ed25519_seed
        key = from_seed(seed, comment: comment)
        raise KeyLoadError, "#{path}: public and private keys do not match" unless key.raw_public_key == pub

        key
      end

      def initialize(pkey, comment)
        @pkey = pkey
        blob = Wire.string('ssh-ed25519') + Wire.string(raw_public_key)
        @public_key = PublicKey.new(type: 'ssh-ed25519', blob: blob, comment: comment.to_s)
      end

      # @return [String] the 32-byte Ed25519 public key
      def raw_public_key
        @pkey.raw_public_key
      end

      # @return [String] the SSH signature of data: string "ssh-ed25519" +
      #   string (64-byte signature)
      def sign(data)
        Wire.string('ssh-ed25519') + Wire.string(@pkey.sign(nil, data.b))
      end

      def inspect
        "#<#{self.class} #{public_key.fingerprint}>"
      end
    end

    # The OpenSSH private key format (PROTOCOL.key in the OpenSSH sources),
    # unencrypted, one key.
    class OpenSSHFormat
      PEM = /-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END OPENSSH PRIVATE KEY-----/m
      MAGIC = "openssh-key-v1\0".b

      def initialize(pem, path)
        @pem = pem.to_s
        @path = path
      end

      # @return [Array(String, String, String)] the 32-byte seed, the
      #   comment and the 32-byte public key
      def ed25519_seed
        private_section(Wire::Reader.new(decode))
      rescue ArgumentError
        fail_with 'malformed OpenSSH private key'
      end

      private

      def decode
        body = @pem[PEM, 1]
        fail_with 'not an OpenSSH private key (expected -----BEGIN OPENSSH PRIVATE KEY-----)' if body.nil?

        body.gsub(/\s+/, '').unpack1('m0')
      end

      def private_section(reader)
        fail_with 'not an OpenSSH private key' unless reader.bytes(MAGIC.bytesize) == MAGIC
        raise KeyLoadError, "#{@path} is encrypted: load it in ssh-agent (ssh-add #{@path})" if reader.string != 'none'

        reader.string # KDF name
        reader.string # KDF options
        fail_with 'several keys in one file are not supported' unless reader.uint32 == 1

        reader.string # public key
        ed25519(Wire::Reader.new(reader.string))
      end

      def ed25519(reader)
        check = reader.uint32
        fail_with 'malformed OpenSSH private key' unless reader.uint32 == check
        check_type(reader.string)
        pub = reader.string
        secret = reader.string
        fail_with 'malformed Ed25519 key' unless secret.bytesize == 64 && secret.byteslice(32, 32) == pub

        [secret.byteslice(0, 32), reader.string, pub]
      end

      def check_type(type)
        raise KeyLoadError, "#{@path} is a FIDO key: load it in ssh-agent (ssh-add #{@path})" if type.start_with?('sk-')

        fail_with "key type #{type} is not supported (use ssh-ed25519)" unless type == 'ssh-ed25519'
      end

      def fail_with(message)
        raise KeyLoadError, "#{@path}: #{message}"
      end
    end
  end
end
