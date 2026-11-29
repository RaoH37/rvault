# frozen_string_literal: true

require_relative 'test_helper'

class ClientTest < Minitest::Test
  include TestHelper

  ACCEPTED = %w[http://localhost:12345 http://127.0.0.1:12345/ http://[::1]:8080 https://vault.example
                https://vault.example:8443].freeze
  REFUSED = ['http://vault.example', 'http://192.168.1.2:12345', 'ftp://localhost', 'https://',
             'https://u:p@vault.example', 'https://vault.example/api', 'https://vault.example?x=1',
             'localhost:12345', ''].freeze

  def test_accepted_urls
    ACCEPTED.each do |url|
      assert_equal '', client(url).url.path, url
    end
  end

  def test_refused_urls
    REFUSED.each do |url|
      assert_raises(Rvault::ConfigError, url) { client(url) }
    end
  end

  def test_credential_inspect_hides_the_secret
    credential = Rvault::Credential.new(id: 1, name: 'db', description: '', format: 'txt', content: 's3cr3t',
                                        created_at: Time.now, updated_at: Time.now)

    refute_match(/s3cr3t/, credential.inspect)
    refute_match(/s3cr3t/, credential.to_s)
    assert_equal 's3cr3t', credential.content
  end

  def test_client_inspect_shows_the_key_fingerprint
    assert_match(/SHA256:/, client('http://localhost').inspect)
  end

  def test_requires_a_key
    Dir.mktmpdir do |dir|
      assert_raises(Rvault::KeyLoadError) { Rvault::Client.from_config(env: { 'XDG_CONFIG_HOME' => dir }) }
    end
  end

  def test_rejects_invalid_requests
    c = client('http://localhost')

    assert_raises(ArgumentError) { c.request('GET', 'credentials') }
    assert_raises(ArgumentError) { c.request('GET', '/a b') }
    assert_raises(ArgumentError) { c.request('PATCH', '/credentials/1') }
  end

  private

  def client(url)
    Rvault::Client.new(url: url, signer: vector_key)
  end
end
