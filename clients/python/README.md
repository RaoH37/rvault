# rvault (Python)

Python client library of [rvault](https://github.com/RaoH37/rvault), a
credentials vault with an SSH-signed API: reads, creates, updates and deletes
the credentials stored on an `rvaultd` server.

- Python 3.11 or later; one dependency, `cryptography` (Ed25519 is not in the
  standard library).
- Every request is signed with an SSH key, from `ssh-agent` (the private key
  never leaves it; FIDO keys work this way) or from an Ed25519 key file.
- Same configuration as the `rvault` command: `RVAULT_URL`, `RVAULT_KEY`,
  `RVAULT_CA`, `~/.config/rvault/client.toml`.
- Typed (`py.typed`, checked with mypy in strict mode).
- Implements [`spec/PROTOCOL.md`](../../spec/PROTOCOL.md) (`rvault-sig-v1`)
  and passes its test vectors; requires an rvault server 0.6.0 or later.

## Installation

From git (the project is in a subdirectory):

```sh
pip install "rvault @ git+https://github.com/RaoH37/rvault@python/v0.1.0#subdirectory=clients/python"
uv add "rvault @ git+https://github.com/RaoH37/rvault@python/v0.1.0#subdirectory=clients/python"
```

From a built wheel:

```sh
cd clients/python
uv build                                   # dist/rvault-<version>-py3-none-any.whl and .tar.gz
pip install dist/rvault-0.1.0-py3-none-any.whl
```

To read passphrase-protected key files without `ssh-agent`, add the
`encrypted-keys` extra (it installs `bcrypt`): `rvault[encrypted-keys]`.

## Usage

```python
import rvault

client = rvault.client()  # RVAULT_URL, RVAULT_KEY, RVAULT_CA, ~/.config/rvault/client.toml

client.raw("MyWebService")  # the secret, a str
client.get("MyWebService")  # rvault.Credential(id, name, description, format, content, created_at, updated_at)
client.get(3)  # by id
client.list()  # [rvault.Credential] without content

created = client.create("api-token", "tok-123")  # format: txt
client.create("my-app", Path("values.yml").read_text(), filename="values.yml")  # format: yaml
client.update(created.id, "api-token", "tok-456", description="CI")  # replaces every field
client.delete(created.id)
```

A reference made of digits only is an id; anything else is a name.
`repr(credential)` never shows the secret.

Explicit settings, instead of or on top of the configuration:

```python
client = rvault.Client("https://vault.example", "~/.ssh/rvault_api", ca_file="/etc/ssl/my-ca.pem", timeout=10)
client = rvault.client(url="https://vault.example")  # configuration, URL overridden
```

A client holds no connection and can be shared between threads.

### Configuration

| Setting | Option | Environment | `client.toml` | Default |
|---|---|---|---|---|
| server URL | `url` | `RVAULT_URL` | `url` | `http://localhost:12345` |
| private key file | `key` | `RVAULT_KEY` | `key` | none |
| extra CA bundle (PEM) | `ca_file` | `RVAULT_CA` | `ca` | none |
| timeout per request (s) | `timeout` | | | 30 |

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
   `key` (Ed25519). A passphrase-protected file is decrypted with the
   passphrase returned by `prompt`, with the `encrypted-keys` extra:

   ```python
   import getpass

   client = rvault.client(prompt=lambda path: getpass.getpass(f"Passphrase for {path}: "))
   ```

   FIDO keys can only be used through the agent.

The public key must be registered on the server (admin page **API keys**),
with the `read` permission (GET only) or `read-write`.

### Errors

All errors inherit from `rvault.RvaultError`:

| Class | When |
|---|---|
| `rvault.NotFoundError` | 404: no such credential |
| `rvault.UnauthorizedError` | 401: key unknown, revoked or expired, or clock off by more than 60 s |
| `rvault.ForbiddenError` | 403: read-only key |
| `rvault.APIError` | any other non-2xx response (`.status`); parent of the three above |
| `rvault.ConfigError` | invalid URL or configuration file |
| `rvault.KeyLoadError`, `rvault.AgentError` | the key cannot be loaded or used |
| `rvault.RvaultError` | network and TLS errors |

```python
try:
    secret = client.raw("MyWebService")
except rvault.NotFoundError:
    secret = None
```

## Development

```sh
cd clients/python
uv sync                    # .venv with the development tools (Python 3.11, see .python-version)
uv run pytest              # tests
uv run ruff check .        # lint (all rules)
uv run ruff format .       # format
uv run mypy                # types, strict
uv build                   # dist/
```

The tests check the shared test vectors (`spec/test-vectors.json`), sign
through a real `ssh-agent`, verify signatures with `ssh-keygen`, and run the
client against a real `rvaultd` built from this repository with `go` (skipped
without `go`, or with `RVAULT_SKIP_INTEGRATION=1`).

Releases are tagged `python/v<version>`.
