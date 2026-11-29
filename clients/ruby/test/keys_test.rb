# frozen_string_literal: true

require_relative 'test_helper'

class KeysTest < Minitest::Test
  include TestHelper

  def setup
    skip 'ssh-keygen not found' unless command?('ssh-keygen')
    @dir = Dir.mktmpdir
  end

  def teardown
    FileUtils.remove_entry(@dir) if @dir
  end

  def test_reads_an_ssh_keygen_key
    path = keygen('id', 'ed25519')
    key = Rvault::Keys::Ed25519Key.read(path)
    pub = Rvault::Keys::PublicKey.read("#{path}.pub")

    assert_equal pub, key.public_key
    assert_equal fingerprint(path), key.public_key.fingerprint
    refute_match(/PRIVATE/, key.inspect)
  end

  def test_signature_verifies_with_ssh_keygen
    path = keygen('id', 'ed25519')
    message = "rvault-sig-v1\nGET\n/credentials"
    blob = Rvault::Signature.sshsig(Rvault::Keys::Ed25519Key.read(path), message)

    assert verified_by_ssh_keygen?("#{path}.pub", message, blob)
  end

  def test_encrypted_key_must_be_in_the_agent
    path = keygen('enc', 'ed25519', passphrase: 'a passphrase')
    error = assert_raises(Rvault::KeyLoadError) { Rvault::Keys::Ed25519Key.read(path) }
    assert_match(/encrypted: load it in ssh-agent/, error.message)
  end

  def test_unsupported_key_types
    path = keygen('ecdsa', 'ecdsa')

    assert_raises(Rvault::KeyLoadError) { Rvault::Keys::Ed25519Key.read(path) }
    assert_raises(Rvault::KeyLoadError) { Rvault::Keys::PublicKey.read("#{path}.pub") }
  end

  def test_malformed_or_missing_keys
    assert_raises(Rvault::KeyLoadError) { Rvault::Keys::PublicKey.parse('ssh-ed25519 not-base64') }
    assert_raises(Rvault::KeyLoadError) { Rvault::Keys::Ed25519Key.parse('garbage') }
    assert_raises(Rvault::KeyLoadError) { Rvault::Keys::Ed25519Key.read(File.join(@dir, 'missing')) }
  end

  private

  def keygen(name, type, passphrase: '')
    path = File.join(@dir, name)
    system('ssh-keygen', '-q', '-t', type, '-N', passphrase, '-C', 'test', '-f', path, exception: true)
    path
  end

  # Checks blob with ssh-keygen -Y verify.
  def verified_by_ssh_keygen?(pub_path, message, blob)
    signers = File.join(@dir, 'signers')
    File.write(signers, "test #{File.read(pub_path)}")
    IO.popen(['ssh-keygen', '-Y', 'verify', '-f', signers, '-I', 'test', '-n', 'rvault-api', '-s',
              armored_signature(blob)], 'r+', err: File::NULL) do |io|
      io.write(message)
      io.close_write
      io.read
    end
    $CHILD_STATUS.success?
  end

  def armored_signature(blob)
    path = File.join(@dir, 'sig')
    File.write(path, "-----BEGIN SSH SIGNATURE-----\n#{[blob].pack('m')}-----END SSH SIGNATURE-----\n")
    path
  end

  def fingerprint(path)
    IO.popen(['ssh-keygen', '-l', '-f', "#{path}.pub"], &:read).split[1]
  end
end
