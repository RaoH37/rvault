# frozen_string_literal: true

$LOAD_PATH.unshift File.expand_path('../lib', __dir__)
require 'rvault'

require 'json'
require 'minitest/autorun'
require 'English'
require 'fileutils'
require 'tmpdir'

module TestHelper
  VECTORS_PATH = File.expand_path('../../../spec/test-vectors.json', __dir__)

  def self.vectors
    @vectors ||= JSON.parse(File.read(VECTORS_PATH))
  end

  def vectors
    TestHelper.vectors
  end

  def vector_key
    Rvault::Keys::Ed25519Key.parse(vectors.dig('key', 'private_key_openssh'))
  end

  def command?(name)
    ENV.fetch('PATH', '').split(File::PATH_SEPARATOR).any? { File.executable?(File.join(_1, name)) }
  end
end
