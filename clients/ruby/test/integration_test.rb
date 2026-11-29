# frozen_string_literal: true

require_relative 'test_helper'
require 'net/http'
require 'securerandom'
require 'socket'

# Runs the client against a real rvaultd, built from this repository with
# go. Skipped without go, or with RVAULT_SKIP_INTEGRATION=1.
class IntegrationTest < Minitest::Test
  include TestHelper

  PASSPHRASE = 'integration test passphrase'
  ADMIN_PASSWORD = 'integration admin password'
  REPO = File.expand_path('../../..', __dir__)

  # One server for all the tests of this class.
  class Server
    attr_reader :url

    def initialize
      @dir = Dir.mktmpdir('rvault-test')
      @api = free_port
      @admin = free_port
      @url = "http://127.0.0.1:#{@api}"
      @pid = start(build)
      wait_until_listening
      sign_in
    end

    def stop
      Process.kill('TERM', @pid)
      Process.wait(@pid)
      FileUtils.remove_entry(@dir)
    end

    # Registers a public key line on the admin "API keys" page.
    def register(public_key, permission)
      res = admin_post('/admin/keys', { 'name' => "k#{SecureRandom.hex(4)}", 'public_key' => public_key,
                                        'permission' => permission })
      raise "register key: #{res.code}" unless res.code == '303'
    end

    private

    def build
      bin = File.join(@dir, 'rvaultd')
      system('go', 'build', '-o', bin, './cmd/rvaultd', chdir: REPO, exception: true)
      bin
    end

    def start(bin)
      Process.spawn({ 'RVAULT_PASSPHRASE' => PASSPHRASE }, bin, '-db', File.join(@dir, 'test.db'),
                    '-addr', "127.0.0.1:#{@api}", '-admin-addr', "127.0.0.1:#{@admin}",
                    out: File.join(@dir, 'log'), err: %i[child out])
    end

    def free_port
      server = TCPServer.new('127.0.0.1', 0)
      server.addr[1]
    ensure
      server&.close
    end

    def wait_until_listening
      100.times do
        return TCPSocket.new('127.0.0.1', @admin).close
      rescue SystemCallError
        sleep 0.1
      end
      raise "rvaultd did not start: #{File.read(File.join(@dir, 'log'))}"
    end

    # First sign-in with the database passphrase, then the admin password.
    def sign_in
      admin_post('/admin/login', { 'login' => 'admin', 'password' => PASSPHRASE })
      res = admin_post('/admin/account', { 'login' => 'admin', 'current_password' => PASSPHRASE,
                                           'new_password' => ADMIN_PASSWORD, 'confirm_password' => ADMIN_PASSWORD })
      raise "admin sign-in: #{res.code}" unless res.code == '303'
    end

    def admin_post(path, form)
      Net::HTTP.start('127.0.0.1', @admin) do |http|
        req = Net::HTTP::Post.new(path)
        req.set_form_data(form)
        req['Cookie'] = @cookie if @cookie
        res = http.request(req)
        cookie = res.get_fields('Set-Cookie')&.find { _1.start_with?('rvault_admin=') }
        @cookie = cookie.split(';').first if cookie
        res
      end
    end
  end

  def self.server
    @server ||= Server.new.tap { |s| Minitest.after_run { s.stop } }
  end

  def setup
    skip 'go not found' unless command?('go')
    skip 'RVAULT_SKIP_INTEGRATION is set' if ENV['RVAULT_SKIP_INTEGRATION']
    @server = self.class.server
  end

  def test_create_deduces_the_format_from_the_filename
    created = writer.create(name: unique('json'), content: '{"u":"bob"}', filename: '/tmp/db.json')

    assert_equal 'json', created.format
    assert_equal '{"u":"bob"}', created.content
  end

  def test_list_omits_the_content
    created = writer.create(name: unique('listed'), content: 'secret')
    listed = writer.list.find { _1.id == created.id }

    assert_equal created.name, listed.name
    assert_nil listed.content
  end

  def test_get_by_name_and_raw_by_id
    created = writer.create(name: unique('db'), description: 'main', content: 'é secret')
    got = writer.get(created.name)

    assert_equal ['main', 'é secret'], [got.description, got.content]
    assert_kind_of Time, got.created_at
    assert_equal 'é secret', writer.raw(created.id)
  end

  def test_update_replaces_every_field
    created = writer.create(name: unique('upd'), description: 'old', content: 'old')
    updated = writer.update(created.id, name: created.name, content: 'new', format: 'txt')

    assert_equal ['new', ''], [updated.content, updated.description]
  end

  def test_delete
    created = writer.create(name: unique('del'), content: 'x')

    assert_nil writer.delete(created.id)
    assert_raises(Rvault::NotFoundError) { writer.get(created.name) }
  end

  def test_names_that_need_escaping
    c = writer
    ['.', '..', '...', 'a b', 'é ✓', 'a+b', '100%', 'a?b#c', '+5', '-1', '~x', 'a&b=c;d', '"q"', 'a\\b'].each do |name|
      created = c.create(name: name, content: "v-#{name}")

      assert_equal "v-#{name}", c.raw(name), name
      c.delete(created.id)
    end
  end

  def test_read_only_key
    reader = client('read')

    assert_kind_of Array, reader.list
    assert_raises(Rvault::ForbiddenError) { reader.create(name: unique('x'), content: 'y') }
  end

  def test_unknown_key
    stranger = Rvault::Client.new(url: @server.url, signer: Rvault::Keys::Ed25519Key.from_seed(SecureRandom.bytes(32)))
    error = assert_raises(Rvault::UnauthorizedError) { stranger.list }

    assert_equal 401, error.status
  end

  def test_validation_error
    error = assert_raises(Rvault::APIError) { writer.create(name: unique('bad'), content: '{', format: 'json') }

    assert_equal 400, error.status
    assert_match(/invalid JSON/, error.message)
  end

  def test_from_config_with_a_key_file
    skip 'ssh-keygen not found' unless command?('ssh-keygen')
    Dir.mktmpdir do |dir|
      key = File.join(dir, 'id')
      system('ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', key, exception: true)
      @server.register(File.read("#{key}.pub"), 'read')
      env = { 'XDG_CONFIG_HOME' => dir, 'RVAULT_URL' => @server.url, 'RVAULT_KEY' => key }

      assert_kind_of Array, Rvault.client(env: env).list
    end
  end

  private

  def writer
    @writer ||= client('read-write')
  end

  def unique(name)
    "#{name}-#{SecureRandom.hex(4)}"
  end

  def client(permission)
    key = Rvault::Keys::Ed25519Key.from_seed(SecureRandom.bytes(32))
    @server.register("#{key.public_key.type} #{[key.public_key.blob].pack('m0')}", permission)
    Rvault::Client.new(url: @server.url, signer: key)
  end
end
