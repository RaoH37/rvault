# frozen_string_literal: true

require_relative 'lib/rvault/version'

Gem::Specification.new do |spec|
  spec.name = 'rvault'
  spec.version = Rvault::VERSION
  spec.authors = ['Maxime Désécot']
  spec.summary = 'Client library of rvault, a credentials vault with an SSH-signed API'
  spec.description = <<~DESC
    Reads, creates, updates and deletes the credentials stored on an rvault server.
    Every request is signed with an SSH key, from ssh-agent or an Ed25519 key file.
    No dependency beyond the Ruby standard library.
  DESC
  spec.homepage = 'https://github.com/RaoH37/rvault'
  spec.license = 'MIT'
  spec.required_ruby_version = '>= 3.3'

  spec.metadata = {
    'homepage_uri' => spec.homepage,
    'source_code_uri' => 'https://github.com/RaoH37/rvault/tree/main/clients/ruby',
    'documentation_uri' => 'https://github.com/RaoH37/rvault/blob/main/spec/PROTOCOL.md',
    'rubygems_mfa_required' => 'true'
  }

  spec.files = Dir['lib/**/*.rb', 'README.md', 'LICENSE']
  spec.require_paths = ['lib']
end
