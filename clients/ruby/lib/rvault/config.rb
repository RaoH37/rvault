# frozen_string_literal: true

module Rvault
  # Client configuration, shared with the rvault command (spec/PROTOCOL.md,
  # section 6). Precedence: explicit options > environment (RVAULT_URL,
  # RVAULT_KEY, RVAULT_CA) > configuration file > defaults.
  Config = Data.define(:url, :key, :ca)

  # Configuration loading.
  class Config
    # Server URL used when none is configured.
    DEFAULT_URL = 'http://localhost:12345'
    KEYS = %w[url key ca].freeze
    ENV_VARS = { 'url' => 'RVAULT_URL', 'key' => 'RVAULT_KEY', 'ca' => 'RVAULT_CA' }.freeze

    # @return [String] $XDG_CONFIG_HOME/rvault/client.toml (default
    #   ~/.config/rvault/client.toml)
    def self.default_path(env = ENV)
      dir = env.fetch('XDG_CONFIG_HOME', '')
      dir = File.join(Dir.home, '.config') if dir.empty? || !File.absolute_path?(dir)
      File.join(dir, 'rvault', 'client.toml')
    end

    # Loads the configuration. Without path, the default file is read if it
    # exists; an explicit path must exist.
    def self.load(path = nil, env: ENV)
      values = read_file(path || default_path(env), !path.nil?).merge(from_env(env))
      url = values['url'].to_s
      new(url: url.empty? ? DEFAULT_URL : url, key: expand_home(values['key']), ca: expand_home(values['ca']))
    end

    # @return [Hash] the settings given by the environment
    def self.from_env(env)
      ENV_VARS.to_h { |name, var| [name, env.fetch(var, '')] }.reject { |_, value| value.empty? }
    end
    private_class_method :from_env

    def self.read_file(path, required)
      values = TOML.parse(File.read(path), path)
      unknown = values.keys - KEYS
      raise ConfigError, "client config #{path}: unknown key #{unknown.first.inspect}" unless unknown.empty?

      values
    rescue Errno::ENOENT
      raise ConfigError, "read client config #{path}: no such file" if required

      {}
    rescue SystemCallError => e
      raise ConfigError, "read client config #{path}: #{e.message}"
    end
    private_class_method :read_file

    # Replaces a leading "~/" with the home directory.
    def self.expand_home(path)
      return nil if path.nil? || path.empty?

      path.start_with?('~/') ? File.join(Dir.home, path.delete_prefix('~/')) : path
    end
  end
end
