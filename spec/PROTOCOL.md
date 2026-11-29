# rvault API protocol

This document is the reference for rvault client libraries. A client that
follows it, and passes the [test vectors](test-vectors.json), works with any
`rvaultd` server speaking `rvault-sig-v1`.

The Go implementation is the package
[`github.com/RaoH37/rvault/client`](../client); the server side is in
`internal/apisig`, `internal/sshkey` and `internal/server`.

## 1. Overview

- The API is JSON over HTTP(S), on its own listener (default
  `http://localhost:12345`).
- **Every request is signed** with an SSH private key whose public key is
  registered on the server (admin page **API keys**). Keys have a `read`
  (GET only) or `read-write` permission, and may be revoked or expire.
- There is no session, token or cookie: each request carries its own
  signature in the `Authorization` header.

## 2. Transport

A client must:

- accept a base URL of the form `scheme://host[:port]`, with an optional
  trailing `/`, and refuse a path prefix, a query, a fragment or user info
  (a reverse proxy rewriting the path would break the signature);
- **refuse plain `http` to anything but a loopback host** (`localhost`,
  `127.0.0.0/8`, `::1`): responses contain secrets;
- use TLS 1.2 or later and verify certificates, optionally against an
  extra CA bundle (PEM);
- **not use an HTTP proxy** and **not follow redirects** (a redirected
  request would be replayed unsigned, or to another host);
- send the request URI exactly as signed: build the path yourself (section
  5) and make sure the HTTP library does not re-encode or normalize it;
- bound the response size (the largest credential is 1 MiB; 8 MiB is a safe
  limit) and the request time (default 30 s).

## 3. Signing a request

### 3.1 Inputs

| Input | Value |
|---|---|
| `method` | HTTP method, upper-cased: `GET`, `POST`, `PUT`, `DELETE` |
| `request_uri` | path and query exactly as sent on the request line, e.g. `/by-name/my%20db/raw` |
| `host` | the `Host` header, normalized (3.3) |
| `ts` | current Unix time in seconds |
| `nonce` | 16 to 128 characters from `[A-Za-z0-9_-]`, random, never reused (e.g. 18 random bytes in base64url without padding) |
| `keyid` | SHA-256 fingerprint of the public key, as printed by `ssh-keygen -l`: `SHA256:` + base64 without padding of SHA-256(public key wire blob) |
| `body_digest` | 3.2 |

### 3.2 Body digest

`sha-256=:` + base64 (standard, padded) of SHA-256(body) + `:` (the
`Content-Digest` format of RFC 9530). A request without a body (GET, DELETE)
uses the digest of the empty string:

```
sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:
```

The client should also send it as the `Content-Digest` header; when present,
the server checks that it matches the body.

### 3.3 Host normalization

From the `Host` header value: remove the port (`:8443`), then the IPv6
brackets, then one trailing dot, then lower-case. Proxies commonly rewrite
the port, so it is not signed.

| Host | Normalized |
|---|---|
| `localhost:12345` | `localhost` |
| `Vault.Example:8443` | `vault.example` |
| `vault.example.` | `vault.example` |
| `[::1]:12345` | `::1` |

### 3.4 Canonical string

The eight lines below joined with `\n` (LF), **without** a trailing newline:

```
rvault-sig-v1
<method>
<request_uri>
<host>
<ts>
<nonce>
<keyid>
<body_digest>
```

Example (from the test vectors):

```
rvault-sig-v1
POST
/credentials
vault.example
1764331200
AAAAAAAAAAAAAAAAAAAAAAAA
SHA256:ZJBaG/rSF1lXDlaq/5l6OD1q/CA/WFJg5fch1EORtxA
sha-256=:9tRXOBSSNfquxsEtUfEwzQxcWqDSGt1BByXuheEN4nM=:
```

### 3.5 SSHSIG signature

The canonical string is signed in the **SSHSIG** format of OpenSSH
(`PROTOCOL.sshsig` in the OpenSSH sources), the format of
`ssh-keygen -Y sign`, with the namespace **`rvault-api`** and the hash
**`sha512`**:

```sh
printf '%s' "$canonical" | ssh-keygen -Y sign -q -f key -n rvault-api   # then strip the armor
```

In SSH wire encoding (`string` = uint32 big-endian length + bytes,
`uint32` = 4 bytes big-endian):

1. The key signs the **signed data**:

   ```
   "SSHSIG"                         6 bytes, no length prefix
   string  namespace                "rvault-api"
   string  reserved                 ""
   string  hash_algorithm           "sha512"
   string  H                        SHA-512(canonical string), 64 bytes
   ```

   The test vectors give it in hex (`signed_data_hex`).

2. The signature is the SSH signature of the signed data: for
   `ssh-ed25519`, `string "ssh-ed25519"` + `string` (64-byte Ed25519
   signature). A FIDO key (`sk-ssh-ed25519@openssh.com`) signs through
   `ssh-agent` (or the security key), which returns the encoded signature
   with its flags and counter: use it as is.

3. The **SSHSIG blob** is:

   ```
   "SSHSIG"                         6 bytes, no length prefix
   uint32  version                  1
   string  public_key               public key wire blob
   string  namespace                "rvault-api"
   string  reserved                 ""
   string  hash_algorithm           "sha512"
   string  signature                from step 2
   ```

Ed25519 signatures are deterministic: with the test key, a correct
implementation reproduces the `signature` of each vector byte for byte.

Supported keys: `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. RSA, DSA and
ECDSA keys are refused by the server.

**With ssh-agent** (`$SSH_AUTH_SOCK`), send `SSH_AGENTC_SIGN_REQUEST` (13)
with the public key blob, the signed data of step 1 and flags 0; the
`SSH_AGENT_SIGN_RESPONSE` (14) carries the signature of step 2. The private
key never leaves the agent, which is the only way to use FIDO keys and the
recommended way for keys protected by a passphrase.

### 3.6 Authorization header

```
Authorization: Signature keyid="<keyid>", ts="<ts>", nonce="<nonce>", sig="<base64 of the SSHSIG blob>"
```

`sig` is standard base64 with padding, without the
`-----BEGIN SSH SIGNATURE-----` armor. The four parameters are required, once
each, quoted, separated by `, `; the header is limited to 4096 bytes.

### 3.7 What the server checks

In order; any failure gives `401` with `{"error":"unauthorized"}` and a
`WWW-Authenticate: Signature` header (the reason is logged on the server,
never returned):

1. the header parses (3.6);
2. `ts` is within ±60 s of the server clock, and not before the server
   started (nonces are kept in memory);
3. `keyid` is a registered key, not revoked, not expired;
4. the `Content-Digest` header, if present, matches the body;
5. the SSHSIG blob is valid for that key, namespace `rvault-api`, over the
   canonical string the server rebuilds from the request;
6. the nonce was not already used by this key while its timestamp is in
   the window (replay). If the server's nonce cache is full, it answers
   `503` with `Retry-After: 60`.

Then a `read` key sending anything but `GET` gets `403`
`{"error":"this key is read-only"}`. The client's clock must be on time
(NTP).

## 4. API

Request bodies are JSON (`Content-Type: application/json`, unknown fields
refused, at most about 3 MiB). Responses are JSON, except `/raw`, and are
sent with `Cache-Control: no-store`.

| Method | Path | Success | Body |
|---|---|---|---|
| GET | `/credentials` | 200 | array of credentials, **without** `credentials` |
| GET | `/credentials/{id}` | 200 | credential |
| GET | `/credentials/{id}/raw` | 200 | the secret alone, `Content-Type` from its format |
| GET | `/by-name/{name}` | 200 | credential |
| GET | `/by-name/{name}/raw` | 200 | the secret alone |
| POST | `/credentials` | 201, `Location: /credentials/{id}` | the created credential |
| PUT | `/credentials/{id}` | 200 | the updated credential |
| DELETE | `/credentials/{id}` | 204 | none |

A **credential**:

```json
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

`credentials` is the secret, a string. Times are RFC 3339.

**POST and PUT body** (PUT replaces every field):

```json
{"name": "db", "description": "", "format": "json", "credentials": "{\"user\":\"bob\"}", "filename": "db.json"}
```

| Field | Rules |
|---|---|
| `name` | required, at most 128 characters, no `/` nor control characters, unique |
| `description` | optional, at most 1024 characters |
| `format` | `txt`, `json`, `yaml`, `toml`, `env` or `pem`. JSON, YAML, TOML and PEM content is validated. When empty: deduced from `filename` (below), else `txt` |
| `credentials` | the secret, at most 1 MiB (UTF-8) |
| `filename` | optional, not stored: the name of the file the secret was read from. Extensions: `.json`; `.yaml`, `.yml`; `.toml`; `.env` and names `.env`, `.env.*`; `.pem`, `.crt`, `.cer`, `.key`; anything else gives `txt` |

`/raw` `Content-Type`: `application/json`, `application/yaml`,
`application/toml`, `application/x-pem-file`, or
`text/plain; charset=utf-8` for `txt` and `env`.

**Errors** are `{"error": "<message>"}`:

| Status | Meaning |
|---|---|
| 400 | invalid input (the message says which field), invalid id |
| 401 | signature refused (3.7) |
| 403 | read-only key; or `Host` header not accepted by the server (plain text body) |
| 404 | no such credential |
| 405 | method not allowed |
| 413 | body too large |
| 500 | server error |
| 503 | server busy (`Retry-After`), retry later |

## 5. Credential references and paths

Clients let users designate a credential by a **reference**: an id or a
name. A reference made only of ASCII digits (`[0-9]+`) is an **id**;
anything else is a **name** (so a credential named `007` cannot be reached
by name).

- id: `/credentials/{ref}`, e.g. `/credentials/42/raw`.
- name: `/by-name/{escaped}`, where `escaped` percent-encodes every UTF-8
  byte except the unreserved characters `A-Z a-z 0-9 - . _ ~`, with
  upper-case hex (`my db` → `my%20db`, `café` → `caf%C3%A9`). The names
  `.` and `..` are encoded entirely (`%2E`, `%2E%2E`), since servers and
  proxies would otherwise read them as path segments.

Updates and deletions take an id: resolve a name with
`GET /by-name/{name}` first.

## 6. Client configuration

To behave like the `rvault` command, a library should read, in this order
of precedence: explicit options, then the environment, then the
configuration file, then the defaults.

| Setting | Environment | File key | Default |
|---|---|---|---|
| server URL | `RVAULT_URL` | `url` | `http://localhost:12345` |
| private key file | `RVAULT_KEY` | `key` | none |
| extra CA bundle (PEM) | `RVAULT_CA` | `ca` | none |

The configuration file is TOML, at `$XDG_CONFIG_HOME/rvault/client.toml`
(default `~/.config/rvault/client.toml`); a leading `~/` in `key` and `ca`
is the home directory; unknown keys are an error.

```toml
url = "https://vault.example"
key = "~/.ssh/rvault_api"
ca = "/etc/ssl/my-ca.pem"
```

Choosing the signing key:

1. if `ssh-agent` is available and a key file is configured, use the agent
   key whose public key is in `<key>.pub`; if no key file is configured,
   use the only supported key of the agent (several: error);
2. otherwise, or if the agent does not hold the key, read the private key
   file (OpenSSH format), asking for its passphrase if it is encrypted.

## 7. Test vectors

[`test-vectors.json`](test-vectors.json) contains:

- `key`: the test key (Ed25519 seed, OpenSSH private key, public key,
  fingerprint). It is public: never register it on a real server;
- `digests`: body → `body_digest`;
- `hosts`: `Host` → normalized host;
- `credential_paths`: reference and suffix → request path;
- `requests`: inputs (`method`, `request_uri`, `host`, `timestamp`,
  `nonce`, `body`) → `body_digest`, `canonical`, `signed_data_hex`,
  `signature` (base64 SSHSIG blob) and `authorization`.

A library's tests should check each of them with the test key loaded from
`private_key_openssh` (or the seed), the timestamp and nonce being given
instead of the clock and a random generator. The vectors are generated and
checked by `client/spec_test.go` (and against `ssh-keygen`):

```sh
go test ./client -run TestSpecVectors           # check
go test ./client -run TestSpecVectors -update   # regenerate after a protocol change
```

## 8. Versions

The first line of the canonical string, `rvault-sig-v1`, and the namespace
`rvault-api` identify the protocol. Any change to sections 3 or 5 requires a
new version and new test vectors; adding endpoints or optional fields does
not.
