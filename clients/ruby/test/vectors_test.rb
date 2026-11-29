# frozen_string_literal: true

require_relative 'test_helper'

# Checks the implementation against the shared test vectors of
# spec/test-vectors.json.
class VectorsTest < Minitest::Test
  include TestHelper

  def test_protocol_identifiers
    assert_equal vectors['version'], Rvault::Signature::VERSION
    assert_equal vectors['namespace'], Rvault::Signature::NAMESPACE
  end

  def test_private_key_matches_the_seed
    seeded = Rvault::Keys::Ed25519Key.from_seed([vectors.dig('key', 'ed25519_seed_hex')].pack('H*'))

    assert_equal seeded.public_key, vector_key.public_key
    assert_equal 'rvault-test-vector', vector_key.public_key.comment
  end

  def test_public_key_and_fingerprint
    assert_equal Rvault::Keys::PublicKey.parse(vectors.dig('key', 'public_key')), vector_key.public_key
    assert_equal vectors.dig('key', 'fingerprint'), vector_key.public_key.fingerprint
  end

  def test_digests
    vectors['digests'].each do |v|
      assert_equal v['digest'], Rvault::Signature.digest(v['body']), v['body'].inspect
    end
  end

  def test_hosts
    vectors['hosts'].each do |v|
      assert_equal v['normalized'], Rvault::Signature.normalize_host(v['host']), v['host']
    end
  end

  def test_credential_paths
    vectors['credential_paths'].each do |v|
      assert_equal v['path'], Rvault::Paths.credential(v['ref'], v['suffix']), v['ref'].inspect
    end
  end

  def test_canonical_strings
    each_request do |v, request, params|
      assert_equal v['canonical'], Rvault::Signature.canonical(request, params), v['description']
    end
  end

  def test_signed_data
    each_request do |v, _request, _params|
      assert_equal v['signed_data_hex'], Rvault::Signature.signed_data(v['canonical']).unpack1('H*'), v['description']
    end
  end

  def test_signatures
    each_request do |v, _request, _params|
      assert_equal v['signature'], [Rvault::Signature.sshsig(vector_key, v['canonical'])].pack('m0'), v['description']
    end
  end

  def test_authorization_headers
    each_request do |v, request, params|
      header = Rvault::Signature.sign_request(vector_key, request, timestamp: params.timestamp, nonce: params.nonce)

      assert_equal v['authorization'], header, v['description']
    end
  end

  private

  def each_request
    vectors['requests'].each do |v|
      request = Rvault::Signature::Request.new(http_method: v['method'], request_uri: v['request_uri'], host: v['host'],
                                               body: v['body'])
      params = Rvault::Signature::Params.new(key_id: vectors.dig('key', 'fingerprint'), timestamp: v['timestamp'],
                                             nonce: v['nonce'])
      yield v, request, params
    end
  end
end
