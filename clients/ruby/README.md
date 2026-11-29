# rvault (Ruby)

Ruby client library of [rvault](https://github.com/RaoH37/rvault), a
credentials vault with an SSH-signed API: reads, creates, updates and deletes
the credentials stored on an `rvaultd` server.

- Ruby 3.3 or later, **no dependency** beyond the standard library.
- Every request is signed with an SSH key, from `ssh-agent` (the private key
  never leaves it; FIDO keys and passphrase-protected keys work this way) or
  from an unencrypted Ed25519 key file.
- Same configuration as the `rvault` command: `RVAULT_URL`, `RVAULT_KEY`,
  `RVAULT_CA`, `~/.config/rvault/client.toml`.
- Implements [`spec/PROTOCOL.md`](../../spec/PROTOCOL.md) (`rvault-sig-v1`)
  and passes its test vectors; requires an rvault server 0.6.0 or later.

## Installation

From a built gem:

```sh
cd clients/ruby
gem build rvault.gemspec          # or: bundle exec rake build (pkg/rvault-<version>.gem)
gem install ./rvault-0.1.0.gem
```

In a project's `Gemfile`, from git (the gemspec is in a subdirectory):

```ruby
gem "rvault", git: "https://github.com/RaoH37/rvault", tag: "ruby/v0.1.0", glob: "clients/ruby/*.gemspec"
```

or from a local checkout, while developing:

```ruby
gem "rvault", path: "../rvault/clients/ruby"
```

## Usage

```ruby
require "rvault"

client = Rvault.client             # RVAULT_URL, RVAULT_KEY, RVAULT_CA, ~/.config/rvault/client.toml

client.raw("MyWebService")         # => the secret, a String
client.get("MyWebService")         # => Rvault::Credential (id, name, description, format, content, ...)
client.get(3)                      # by id
client.list                        # => [Rvault::Credential] without content

created = client.create(name: "api-token", content: "tok-123")                         # format: txt
client.create(name: "my-app", content: File.read("values.yml"), filename: "values.yml") # format: yaml
client.update(created.id, name: "api-token", content: "tok-456", description: "CI")    # replaces every field
client.delete(created.id)
```

A reference made of digits only is an id; anything else is a name.
`Credential#inspect` never shows the secret.

Explicit settings, instead of or on top of the configuration:

```ruby
client = Rvault::Client.new(url: "https://vault.example", key: "~/.ssh/rvault_api",
                            ca_file: "/etc/ssl/my-ca.pem", timeout: 10)
client = Rvault.client(url: "https://vault.example")   # configuration, URL overridden
```

A client holds no connection and can be shared between threads.

### Configuration

| Setting | Option | Environment | `client.toml` | Default |
|---|---|---|---|---|
| server URL | `url:` | `RVAULT_URL` | `url` | `http://localhost:12345` |
| private key file | `key:` | `RVAULT_KEY` | `key` | none |
| extra CA bundle (PEM) | `ca_file:` | `RVAULT_CA` | `ca` | none |
| timeout per request (s) | `timeout:` | | | 30 |

Options win over the environment, which wins over the file
(`$XDG_CONFIG_HOME/rvault/client.toml`, default
`~/.config/rvault/client.toml`):

```toml
url = "https://vault.example"
key = "~/.ssh/rvault_api"
```

Plain `http` is refused except to `localhost`; the client uses no HTTP
proxy and does not follow redirects.

### Keys

1. With `ssh-agent` running (`SSH_AUTH_SOCK`): the agent key whose public key
   is in `<key>.pub`, or, without `key`, the only supported key of the agent.
2. Otherwise, or if the agent does not hold that key: the private key file
   `key`. Only **unencrypted Ed25519** files can be read directly; load
   passphrase-protected and FIDO keys in the agent (`ssh-add`).

The public key must be registered on the server (admin page **API keys**),
with the `read` permission (GET only) or `read-write`.

### Errors

All errors inherit from `Rvault::Error`:

| Class | When |
|---|---|
| `Rvault::NotFoundError` | 404: no such credential |
| `Rvault::UnauthorizedError` | 401: key unknown, revoked or expired, or clock off by more than 60 s |
| `Rvault::ForbiddenError` | 403: read-only key |
| `Rvault::APIError` | any other non-2xx response (`#status`); parent of the three above |
| `Rvault::ConfigError` | invalid URL or configuration file |
| `Rvault::KeyLoadError`, `Rvault::AgentError` | the key cannot be loaded or used |
| `Rvault::Error` | network and TLS errors |

```ruby
begin
  secret = client.raw("MyWebService")
rescue Rvault::NotFoundError
  secret = nil
end
```

## Development

```sh
cd clients/ruby
bundle install
bundle exec rake          # tests + RuboCop
bundle exec rake test     # tests only
bundle exec rake build    # pkg/rvault-<version>.gem
```

The tests check the shared test vectors (`spec/test-vectors.json`), sign
through a real `ssh-agent`, verify signatures with `ssh-keygen`, and run the
client against a real `rvaultd` built from this repository with `go` (skipped
without `go`, or with `RVAULT_SKIP_INTEGRATION=1`).

Releases are tagged `ruby/v<version>`.
