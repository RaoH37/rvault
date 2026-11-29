# frozen_string_literal: true

require_relative 'rvault/version'
require_relative 'rvault/errors'
require_relative 'rvault/wire'
require_relative 'rvault/keys'
require_relative 'rvault/agent'
require_relative 'rvault/signer'
require_relative 'rvault/signature'
require_relative 'rvault/toml'
require_relative 'rvault/config'
require_relative 'rvault/credential'
require_relative 'rvault/paths'
require_relative 'rvault/server_url'
require_relative 'rvault/transport'
require_relative 'rvault/client'

# Client library of rvault, a credentials vault: reads the credentials
# stored on an rvault server, signing every request with an SSH key
# (ssh-agent or key file).
#
#   require "rvault"
#
#   client = Rvault.client            # RVAULT_URL, RVAULT_KEY, ~/.config/rvault/client.toml
#   client.raw("my-service")          # => the secret
module Rvault
  # Shortcut for Client.from_config.
  def self.client(...)
    Client.from_config(...)
  end
end
