# rvault

A credentials vault: an HTTP JSON API and an admin interface backed by an
encrypted SQLite database.

- Static Go binaries, pure-Go SQLite (`modernc.org/sqlite`): **no CGO, no
  system dependency**.
- The secret content of each credential is encrypted with **AES-256-GCM**; the
  key is derived from a passphrase with **Argon2id**.
- API requests are **signed with an SSH key** (Ed25519, ssh-agent and FIDO
  keys supported); the admin interface requires a sign-in.
- Loopback only by default; can be exposed over HTTPS or behind a reverse
  proxy.
- Two Debian packages: `rvault-server` (the `rvaultd` server) and `rvault`
  (the command line client, can be installed alone on any machine).

```console
$ rvault get 1
{
  "id": 1,
  "name": "MyWebService",
  "description": "a description",
  "format": "json",
  "credentials": "{\"user\":\"bob\",\"password\":\"...\"}",
  "created_at": "2026-11-18T19:40:36+01:00",
  "updated_at": "2026-11-18T19:40:36+01:00"
}
```

## Quick start

```sh
make build                    # builds ./rvaultd (server) and ./rvault (client)
./rvaultd                     # prompts for the passphrase (confirmed on first run)
```

The API listens on <http://localhost:12345> and the admin interface on a
separate listener, <http://localhost:12346/admin>.

| Option | Default | |
|---|---|---|
| `-config` | none | TOML configuration file (see below) |
| `-addr` | `127.0.0.1:12345` | API listen address |
| `-admin-addr` | `127.0.0.1:12346` | admin interface listen address, `""` to disable |
| `-db` | `$XDG_DATA_HOME/rvault/rvault.db` (`~/.local/share/...`) | database path |
| `-version` | | print the version |

Precedence: flags > config file > defaults.

### Configuration file

```toml
addr = "127.0.0.1:12345"         # API
admin_addr = "127.0.0.1:12346"   # admin interface; "" disables it
db = "/var/lib/rvault/rvault.db"

tls = "off"                      # off | on | proxy
# tls = "on": served over HTTPS (TLS 1.3 only). Each path is a PEM file, or
# "credential:NAME" for a systemd credential ($CREDENTIALS_DIRECTORY/NAME).
tls_cert = "/etc/rvault/tls.crt"
tls_key = "credential:tls.key"
# tls = "proxy": plain HTTP behind a TLS-terminating reverse proxy; only
# these proxies may set X-Forwarded-For.
trusted_proxies = ["127.0.0.1"]
# Host names accepted in the Host header, besides loopback names.
allowed_hosts = ["vault.example"]
```

With `tls = "off"`, both listeners must be on loopback addresses. The
certificate is loaded at start-up: restart the service after a renewal.

The passphrase is read from, in order: the systemd credential `passphrase`
(`$CREDENTIALS_DIRECTORY/passphrase`), the `RVAULT_PASSPHRASE` environment
variable, or an interactive prompt. New passphrases must be at least 12
characters long.

## Admin interface

The first sign-in uses the login `admin` and the **database passphrase**; you
are then asked to choose an admin password, which must differ from the
passphrase. From the account page you can change the login and the
password; saving signs out every other session.

- The credential and API key lists are searched (every word must match,
  case-insensitively), sorted by clicking a column header, and paginated
  by 50. The search, sort and page are in the URL, so a view can be
  bookmarked. Credentials are searched by name, description, format or
  ID; keys by name, comment, fingerprint, type, permission or status
  (`active`, `expired`, `revoked`). Keys are listed active first.
- The **API keys** page registers the OpenSSH public keys (`ssh-ed25519`
  or `sk-ssh-ed25519@openssh.com`) allowed to use the API, each with a
  `read` or `read-write` permission and an optional expiry date and time
  (server time zone), changes or removes the expiry of a key (even an
  expired one), and revokes keys. From its expiry on, a key's requests get
  `401`; it is listed as *expired*.
- Sessions are kept in memory (a restart signs everybody out) and expire
  after 30 minutes of inactivity, or 12 hours after sign-in.
- After 5 failed sign-ins, a client must wait 1 s, then 2 s, 4 s... up to
  15 minutes. More than 30 failures within a minute, from any client, lock
  every sign-in for a minute.
- Forgot the admin password? With the Debian package, run
  `sudo rvault-admin-reset`; otherwise stop the server and run
  `rvaultd admin-reset` (it asks for the database passphrase). The next
  sign-in is again `admin` + database passphrase.

## API

Every request must be signed by a key registered on the admin **API keys**
page, not revoked nor expired; `read` keys may only `GET`. Unsigned or
invalid requests get
`401 Unauthorized` (the reason is logged, never returned).

| Method | Route | Description |
|---|---|---|
| GET | `/credentials` | list (without secrets) |
| GET | `/credentials/{id}` | full JSON, secret decrypted |
| GET | `/credentials/{id}/raw` | raw secret, `Content-Type` from its format |
| GET | `/by-name/{name}` · `/by-name/{name}/raw` | same, by name |
| POST | `/credentials` | create: `{"name","description","format","credentials","filename"}` |
| PUT | `/credentials/{id}` | replace |
| DELETE | `/credentials/{id}` | delete |

Formats: `txt`, `json`, `yaml`, `toml`, `env`, `pem`. JSON, YAML, TOML and PEM
content is validated when saved.

When `format` is empty, the optional `filename` (the name of the file the
content comes from; not stored) gives it by extension: `.json`; `.yaml`,
`.yml`; `.toml`; `.env`, `.env.*`; `.pem`, `.crt`, `.cer`, `.key`; anything
else is `txt`. Without `filename` either, the format is `txt`.

Limits: name ≤ 128 characters (no `/`), description ≤ 1024 characters,
content ≤ 1 MiB.

### Client

```sh
ssh-keygen -t ed25519 -f ~/.ssh/rvault_api   # then add the .pub on the admin "API keys" page

rvault list
rvault raw MyWebService > config.json
rvault get 3
rvault copy MyWebService                    # the secret, to the clipboard
rvault copy MyWebService users.alice.password   # one value of it
rvault copy -clear 45s MyWebService password     # cleared after 45 seconds
rvault create -name api-token -format txt -file token.txt   # or from stdin
rvault create -name my-app -file values.yml                 # format from the extension: yaml
rvault update api-token -description "CI token"             # only the given fields
rvault delete api-token
```

`rvault` is the client alone (no server, no SQLite), in the `rvault` package;
the server package depends on it. An all-digit reference is an id, anything
else a name.

`rvault copy <id|name> [key]` puts the secret in the clipboard without
printing it. With a key, only the value at this dotted path is copied:
`admin.password`, `users.alice.password`, `servers.0.host` (a number is a
list index; `\.` is a dot inside a key). It works with JSON, YAML (anchors
and `<<` merges included, scalars copied as written), TOML and env content;
a `txt` credential is tried in each of these formats. An object or a list is
copied in the content's format. An unparsable content, a missing key or a
path through a scalar is an error, and nothing is copied. The clipboard is
written with `wl-copy` (Wayland), `xclip` or `xsel` (X11), `pbcopy` (macOS)
or `clip.exe` (Windows, WSL), the secret being passed on their standard
input; an SSH session without a display has no clipboard.

With `-clear 45s` (any Go duration up to `24h`, before or after the
arguments), a background process detached from the terminal empties the
clipboard after the delay, unless its content changed meanwhile (it is given
only the SHA-256 of the secret). Without `-clear`, the secret stays in the
clipboard.

The server URL defaults to `http://localhost:12345`; on another machine, give
it on the command line or in the environment:

```sh
rvault -url https://vault.example list
RVAULT_URL=https://vault.example rvault list
```

Each setting is taken from, in order: the option (`-url`, `-key`, `-ca`), the
environment (`RVAULT_URL`, `RVAULT_KEY`, `RVAULT_CA`), the
configuration file `~/.config/rvault/client.toml` (or `-config`), then the
default:

```toml
url = "https://vault.example"     # default http://localhost:12345
key = "~/.ssh/rvault_api"
ca = "/etc/ssl/my-ca.pem"         # optional extra CA
```

When `ssh-agent` holds the key, the agent signs (the private key never
leaves it; FIDO keys work this way, with a touch per request); otherwise
the key file is read, asking for its passphrase if needed. The client
refuses plain HTTP to a non-loopback host and never follows redirects.

Without the binary, [`contrib/rvault-curl`](contrib/rvault-curl)
does the same with `curl`, `openssl` and `ssh-keygen`:

```sh
RVAULT_KEY=~/.ssh/rvault_api contrib/rvault-curl GET /by-name/MyWebService/raw
contrib/rvault-curl POST /credentials '{"name":"t","format":"txt","credentials":"tok"}'
```

### Go library

The package [`github.com/RaoH37/rvault/client`](client) is the client used
by `rvault`, for Go programs; it reads the same configuration:

```go
import "github.com/RaoH37/rvault/client"

cfg, err := client.LoadConfig(client.DefaultConfigPath(), false) // + RVAULT_URL, RVAULT_KEY, RVAULT_CA
if err != nil {
	return err
}
c, err := client.NewFromConfig(cfg, client.Options{})
if err != nil {
	return err
}
defer c.Close()

secret, err := c.Raw(ctx, "MyWebService") // or c.Get, c.List, c.Create, c.Update, c.Delete
if errors.Is(err, client.ErrNotFound) {
	...
}
```

Importing it does not pull the server nor SQLite into the program.

### Other languages

| Language | Directory | |
|---|---|---|
| Go | [`client/`](client) | see above |
| Ruby (3.3+) | [`clients/ruby/`](clients/ruby) | gem `rvault`, no dependency |
| Python (3.11+) | [`clients/python/`](clients/python) | package `rvault`, depends on `cryptography` |
| Node.js (22+) | [`clients/node/`](clients/node) | package `rvault`, TypeScript, no dependency |

### Protocol

[`spec/PROTOCOL.md`](spec/PROTOCOL.md) describes the API and how requests
are signed (SSHSIG, namespace `rvault-api`), for client libraries in other
languages; [`spec/test-vectors.json`](spec/test-vectors.json) holds test
vectors that every implementation should pass (generated and checked by
`client/spec_test.go`, and against `ssh-keygen`).

## Changing the passphrase

```sh
rvaultd rekey                               # default database, or -db / -config
printf '%s\n%s\n' "$OLD" "$NEW" | rvaultd rekey -stdin
```

Every credential is re-encrypted with a new salt in a single transaction: on
error the database is left untouched. The server must be stopped (the
database is locked while a server uses it). Old ciphertexts are wiped from the
file (`secure_delete`, WAL truncated).

## Debian package and systemd service

```sh
make deb                  # version from the latest git tag; runs the tests, then builds
                          # dist/rvault-server_<version>_<arch>.deb  (server)
                          # dist/rvault_<version>_<arch>.deb         (client)
make install              # builds, then installs both with apt
make install-client       # builds, then installs the client only
```

The `rvault-server` package depends on `rvault`, so the administrators of
the server always have the command line client. `rvault` depends on nothing and installs no service: install it
alone on the machines that only read credentials, then point it at the server
with `-url` or `RVAULT_URL` (see [Client](#client)):

```sh
sudo apt install ./rvault_<version>_<arch>.deb
```

- **Install**: creates the `rvault` system user and `/var/lib/rvault`
  (0700), asks for the passphrase (debconf), then enables and starts
  `rvaultd.service` at boot.
- **Upgrade**: build a higher version and `apt install` it again; the service
  restarts with the new binary, the configuration and passphrase are kept.
- **Configuration**: `/etc/rvault/config.toml` (see above; owned by
  `root:rvault`, mode 0640), then `sudo systemctl restart rvaultd`.
- **Commands**: `rvault-passphrase` (see below), `rvault-admin-reset`,
  `rvault`; the shell client is in
  `/usr/share/doc/rvault/examples/rvault-curl`.
- **Logs**: `journalctl -u rvaultd -f`
- **Removal**: `sudo apt remove rvault-server` (the server; `rvault`
  stays until removed too); `apt purge` also deletes the
  configuration and the encrypted passphrase. The database in
  `/var/lib/credentials` is **never** deleted automatically.

### Service passphrase

The service must start unattended, so the passphrase has to be available on
the machine, but never in clear text. It is encrypted with `systemd-creds` in
`/etc/rvault/passphrase.cred`, using the **TPM2** chip and the host key
(`/var/lib/systemd/credential.secret`, readable by root only). At start-up,
systemd decrypts it and hands it to the service alone.

As a result, a copy of the database, the configuration and the `.cred` file
(backup, stolen disk) is useless on another machine. Keep the passphrase in
your password manager: it is what lets you restore the database elsewhere.

```sh
sudo rvault-passphrase           # set the passphrase (if skipped at install time,
                                      # after a motherboard change or a TPM reset)
sudo rvault-passphrase --change  # change it: stops the service, re-encrypts the
                                      # database, updates the .cred file, restarts
```

### Migrating from the credentials packages

Up to 0.5.0 the project was named `credentials` (packages `credentials` and
`credentials-client`, service `credentials`, data in `/var/lib/credentials`).
The `rvault` packages do not take over that data automatically; on the
server, as root:

```sh
systemctl disable --now credentials                # stop the old service
apt install ./rvault-server_<version>_<arch>.deb ./rvault_<version>_<arch>.deb
                                                   # leave the passphrase empty
install -o rvault -g rvault -m 0600 /var/lib/credentials/credentials.db /var/lib/rvault/rvault.db
install -m 0600 /etc/credentials/passphrase.cred /etc/rvault/passphrase.cred
editor /etc/rvault/config.toml                     # copy your settings from
                                                   # /etc/credentials/config.toml (keep the new db path)
systemctl enable --now rvaultd
rvault -key ~/.ssh/credentials_api list            # check
apt purge credentials credentials-client           # the old database is kept
```

If `/var/lib/credentials/credentials.db-wal` exists after the old service has
stopped, copy it too, as `/var/lib/rvault/rvault.db-wal`. The database keeps
its credentials, admin account and API keys. Once everything works, delete
`/var/lib/credentials` and, if you wish, the old `credentials` system user.

The request signature changed (namespace `rvault-api`), so old clients no
longer work: install `rvault` on the client machines, rename the
`CREDENTIALS_URL`, `CREDENTIALS_KEY`, `CREDENTIALS_CA` and
`CREDENTIALS_PASSPHRASE` variables to `RVAULT_...`, move
`~/.config/credentials/` to `~/.config/rvault/`, and replace
`credentials-curl` with `rvault-curl`. The SSH keys themselves do not change.

## Exposing the server

By default both listeners are on loopback. To reach the API from other
machines, keep the admin interface on loopback (use `ssh -L 12346:localhost:12346`
to administer remotely) and choose one of:

**Native HTTPS**

```toml
addr = "0.0.0.0:12345"
tls = "on"
tls_cert = "/etc/rvault/tls.crt"
tls_key = "credential:tls.key"
allowed_hosts = ["vault.example"]
```

**Behind a reverse proxy** (TLS terminated by nginx on the same machine)

```toml
addr = "127.0.0.1:12345"
tls = "proxy"
trusted_proxies = ["127.0.0.1"]
allowed_hosts = ["vault.example"]
```

```nginx
server {
    listen 443 ssl;
    server_name vault.example;
    # ssl_certificate ...; ssl_certificate_key ...;
    client_max_body_size 4m;
    location / {
        proxy_pass http://127.0.0.1:12345;   # no URI part: the request URI is passed unchanged
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

The request URI and host name are signed: the proxy must forward them
unchanged (the port may differ). A path prefix (`/vault/...`) is not
supported.

The systemd unit only allows loopback traffic. Open it, and hand the TLS key
to the service, with a drop-in (`sudo systemctl edit rvaultd`):

```ini
[Service]
IPAddressAllow=192.168.1.0/24
LoadCredential=tls.key:/etc/rvault/tls.key
```

Keep `/etc/rvault/tls.key` owned by root, mode 0600: systemd reads it
and gives the service a private copy. Restart the service after a
certificate renewal.

## Security model

- **At rest**: the `credentials` column is encrypted (AES-256-GCM, Argon2id
  key). Each ciphertext is bound to its row id (associated data), so values
  cannot be swapped between rows. Names, descriptions and formats are **not**
  encrypted. The admin account and the API keys are sealed with the same
  key. Database files are created with owner-only permissions.
- **Network**: the API and the admin interface are separate listeners;
  plain HTTP is refused on non-loopback addresses; optional HTTPS (TLS 1.3,
  HSTS); rejects requests whose `Host` header is neither local nor listed in
  `allowed_hosts` (DNS rebinding); rejects cross-origin
  browser writes (CSRF). Responses are sent with `Cache-Control: no-store`, a
  strict Content-Security-Policy and anti-framing headers.
- **API**: every request is signed with an SSH key over its method, path,
  host, body digest, a timestamp and a nonce, so it cannot be modified,
  redirected or replayed. Keys have a `read` or `read-write` permission
  and an optional expiry; their records are sealed with the vault key, so editing the database
  file cannot grant or restore access, nor extend an expiry. Each request is logged with the name
  of the key.
- **Admin interface**: sign-in required; admin password hashed with Argon2id
  and sealed with the vault key; session cookie `HttpOnly`, `Secure`,
  `SameSite=Strict`; sign-ins are throttled.
- **Not covered**: anyone who can read a client's private key can use the
  API with its permission (protect it with a passphrase, ssh-agent or a
  FIDO key). Signatures authenticate requests but do not encrypt them: use
  TLS whenever the server is not on loopback. Losing the passphrase means
  losing the secrets.

## Development

```sh
make check        # gofmt, go vet, tests with the race detector
```

Layout:

```
cmd/rvaultd/       server binary: server, rekey and admin-reset commands
cmd/rvault/        client binary (client only, no server packages)
client/            Go client library (public): signing, configuration, typed API
internal/apisig/   request signing protocol (shared by server and client)
internal/clientcli/ command line client (the rvault command)
internal/config/   flags + TOML configuration
internal/server/   HTTP API, admin interface, sessions, security middleware
internal/sshkey/   OpenSSH public keys and SSHSIG signatures
internal/store/    SQLite storage, migrations, admin account, API keys
internal/vault/    Argon2id + AES-256-GCM, password hashing
clients/node/      Node.js client library (package rvault, TypeScript)
clients/python/    Python client library (package rvault)
clients/ruby/      Ruby client library (gem rvault)
contrib/           rvault-curl: signed requests with curl + ssh-keygen
packaging/         .deb build script, systemd unit, maintainer scripts
spec/              API protocol and test vectors for client libraries
```

`internal/store/testdata/legacy.db` is a database created by the first version
of the program (test passphrase `legacy-passphrase`); it guards backward
compatibility of the storage format.
