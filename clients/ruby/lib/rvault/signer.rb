# frozen_string_literal: true

module Rvault
  # Chooses the key that signs API requests. A signer responds to
  # #public_key (Keys::PublicKey) and #sign(data) (SSH signature).
  module Signer
    # Signs with a key held by ssh-agent.
    class AgentSigner
      attr_reader :public_key

      def initialize(agent, public_key)
        @agent = agent
        @public_key = public_key
      end

      def sign(data)
        @agent.sign(@public_key, data)
      end

      def inspect
        "#<#{self.class} #{public_key.fingerprint} via ssh-agent>"
      end
    end

    module_function

    # Returns the signer to use, as described in spec/PROTOCOL.md:
    #
    # - with ssh-agent running (agent_socket), the agent key matching
    #   key_path (its .pub file), or the only supported key of the agent
    #   when key_path is nil;
    # - otherwise, or if the agent does not hold the key, the private key
    #   file key_path (unencrypted Ed25519; other keys must be in the agent).
    def load(key_path, agent_socket: ENV.fetch('SSH_AUTH_SOCK', nil))
      key_path = nil if key_path.to_s.empty?
      from_agent(key_path, agent_socket) || from_file(key_path)
    end

    # @return [AgentSigner, nil] nil if the key must be read from its file
    def from_agent(key_path, agent_socket)
      return nil if agent_socket.to_s.empty?

      want = wanted_key(key_path)
      return nil if key_path && want.nil? # no .pub file: the agent key cannot be selected

      agent_signer(Agent.new(agent_socket), want, required: key_path.nil?)
    end

    def from_file(key_path)
      if key_path.nil?
        raise KeyLoadError, 'no key: set key (or RVAULT_KEY, or key in the client configuration), ' \
                            'or load the key in ssh-agent'
      end

      Keys::Ed25519Key.read(key_path.delete_suffix('.pub'))
    end

    # The public key of key_path (key_path.pub, or key_path itself if it is
    # a .pub file); nil if there is no .pub file next to a private key.
    def wanted_key(key_path)
      return nil if key_path.nil?

      pub = key_path.end_with?('.pub') ? key_path : "#{key_path}.pub"
      return nil if !File.exist?(pub) && !key_path.end_with?('.pub')

      Keys::PublicKey.read(pub)
    end

    def agent_signer(agent, want, required:)
      keys = agent.keys
      return (AgentSigner.new(agent, want) if keys.include?(want)) if want

      case keys.size
      when 1 then AgentSigner.new(agent, keys.first)
      when 0 then raise KeyLoadError, "ssh-agent has no supported key (#{Keys::ALLOWED_TYPES.join(', ')})"
      else raise KeyLoadError, 'ssh-agent holds several supported keys: choose one with key'
      end
    rescue AgentError
      raise if required

      nil # the agent is unusable: fall back to the key file
    end
  end
end
