# frozen_string_literal: true

require_relative 'test_helper'

class ConfigTest < Minitest::Test
  def setup
    @dir = Dir.mktmpdir
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def test_defaults_without_file
    config = Rvault::Config.load(env: { 'XDG_CONFIG_HOME' => @dir })

    assert_equal Rvault::Config::DEFAULT_URL, config.url
    assert_nil config.key
    assert_nil config.ca
  end

  def test_precedence_environment_over_file
    write('client.toml', %(url = "https://file.example"\nkey = "~/.ssh/rvault_api"\nca = "/etc/ca.pem"\n))
    env = { 'XDG_CONFIG_HOME' => @dir, 'RVAULT_URL' => 'https://env.example', 'RVAULT_CA' => '' }
    config = Rvault::Config.load(env: env)

    assert_equal 'https://env.example', config.url
    assert_equal File.join(Dir.home, '.ssh/rvault_api'), config.key
    assert_equal '/etc/ca.pem', config.ca
  end

  def test_explicit_path_must_exist
    assert_raises(Rvault::ConfigError) { Rvault::Config.load(File.join(@dir, 'missing.toml'), env: {}) }
  end

  def test_unknown_key
    path = write('other.toml', %(url = "https://x.example"\nproxy = "y"\n))
    error = assert_raises(Rvault::ConfigError) { Rvault::Config.load(path, env: {}) }
    assert_match(/unknown key "proxy"/, error.message)
  end

  def test_default_path
    assert_equal File.join(@dir, 'rvault', 'client.toml'), Rvault::Config.default_path({ 'XDG_CONFIG_HOME' => @dir })
    assert_equal File.join(Dir.home, '.config', 'rvault', 'client.toml'),
                 Rvault::Config.default_path({ 'XDG_CONFIG_HOME' => 'relative' })
  end

  private

  def write(name, content)
    path = name == 'client.toml' ? File.join(@dir, 'rvault', name) : File.join(@dir, name)
    FileUtils.mkdir_p(File.dirname(path))
    File.write(path, content)
    path
  end
end
