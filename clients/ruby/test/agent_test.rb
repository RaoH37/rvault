# frozen_string_literal: true

require_relative 'test_helper'

# Signs through a real ssh-agent.
class AgentTest < Minitest::Test
  include TestHelper

  def setup
    skip 'ssh-agent not found' unless command?('ssh-agent') && command?('ssh-add') && command?('ssh-keygen')
    @dir = Dir.mktmpdir
    @sock = File.join(@dir, 'agent.sock')
    @agent = Process.spawn('ssh-agent', '-D', '-a', @sock, out: File::NULL, err: File::NULL)
    50.times { File.exist?(@sock) ? break : sleep(0.05) }
    @key = File.join(@dir, 'id')
    system('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', 'test', '-f', @key, exception: true)
  end

  def teardown
    return unless @agent

    Process.kill('TERM', @agent)
    Process.wait(@agent)
    FileUtils.remove_entry(@dir)
  end

  def test_agent_key_matching_the_key_file
    add(@key)
    signer = Rvault::Signer.load(@key, agent_socket: @sock)

    assert_instance_of Rvault::Signer::AgentSigner, signer
    assert_equal Rvault::Keys::PublicKey.read("#{@key}.pub"), signer.public_key
  end

  # Ed25519 is deterministic: the agent and the file give the same signature.
  def test_agent_signature_matches_the_key_file
    add(@key)
    signer = Rvault::Signer.load(@key, agent_socket: @sock)
    file_key = Rvault::Keys::Ed25519Key.read(@key)

    assert_equal Rvault::Signature.sshsig(file_key, 'message'), Rvault::Signature.sshsig(signer, 'message')
  end

  def test_only_key_of_the_agent_without_key_path
    add(@key)

    assert_equal Rvault::Keys::PublicKey.read("#{@key}.pub"), Rvault::Signer.load(nil, agent_socket: @sock).public_key
  end

  def test_falls_back_to_the_file_when_the_agent_lacks_the_key
    signer = Rvault::Signer.load(@key, agent_socket: @sock)

    assert_instance_of Rvault::Keys::Ed25519Key, signer
  end

  def test_empty_agent
    assert_raises(Rvault::KeyLoadError) { Rvault::Signer.load(nil, agent_socket: @sock) }
  end

  def test_no_agent_and_no_key
    assert_raises(Rvault::AgentError) { Rvault::Signer.load(nil, agent_socket: File.join(@dir, 'none')) }
    assert_raises(Rvault::KeyLoadError) { Rvault::Signer.load(nil, agent_socket: nil) }
  end

  def test_several_keys_in_the_agent
    other = File.join(@dir, 'other')
    system('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', other, exception: true)
    add(@key)
    add(other)
    error = assert_raises(Rvault::KeyLoadError) { Rvault::Signer.load(nil, agent_socket: @sock) }
    assert_match(/several/, error.message)
  end

  private

  def add(path)
    system({ 'SSH_AUTH_SOCK' => @sock }, 'ssh-add', '-q', path, err: File::NULL, exception: true)
  end
end
