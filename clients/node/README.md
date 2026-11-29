# rvault (Node.js)

Node.js client library of [rvault](https://github.com/RaoH37/rvault), a
credentials vault with an SSH-signed API: reads, creates, updates and deletes
the credentials stored on an `rvaultd` server.

- Node.js 22 or later, **no dependency**: Ed25519, ssh-agent, HTTP and TLS
  come from Node itself.
- Written in TypeScript: ES module with type declarations; CommonJS projects
  can `require()` it too (Node 22.12+).
- Every request is signed with an SSH key, from `ssh-agent` (the private key
  never leaves it; FIDO keys and passphrase-protected keys work this way) or
  from an unencrypted Ed25519 key file.
- Same configuration as the `rvault` command: `RVAULT_URL`, `RVAULT_KEY`,
  `RVAULT_CA`, `~/.config/rvault/client.toml`.
- Implements [`spec/PROTOCOL.md`](../../spec/PROTOCOL.md) (`rvault-sig-v1`)
  and passes its test vectors; requires an rvault server 0.6.0 or later.

## Installation

From a packed tarball:

```sh
cd clients/node
npm install
npm pack                                  # builds dist/, then rvault-0.1.0.tgz
cd ~/my-project && npm install /path/to/rvault-0.1.0.tgz
```

or from a local checkout, while developing (run `npm run build` in
`clients/node` first):

```sh
npm install /path/to/rvault/clients/node
```

npm cannot install a package from a subdirectory of a git repository: use the
tarball (it can be attached to a release) or a local path.

## Usage

```ts
import * as rvault from "rvault";

const client = await rvault.client(); // RVAULT_URL, RVAULT_KEY, RVAULT_CA, ~/.config/rvault/client.toml

await client.raw("MyWebService"); // the secret, a string
await client.get("MyWebService"); // rvault.Credential { id, name, description, format, content, createdAt, updatedAt }
await client.get(3); // by id
await client.list(); // rvault.Credential[] without content

const created = await client.create({ name: "api-token", content: "tok-123" }); // format: txt
await client.create({ name: "my-app", content: readFileSync("values.yml", "utf8"), filename: "values.yml" }); // yaml
await client.update(created.id, { name: "api-token", content: "tok-456", description: "CI" }); // replaces every field
await client.delete(created.id);
```

From CommonJS: `const rvault = require("rvault");`.

A reference made of digits only is an id; anything else is a name.
`console.log(credential)` never shows the secret.

Explicit settings, instead of or on top of the configuration:

```ts
const client = await rvault.Client.create({
  url: "https://vault.example",
  key: "~/.ssh/rvault_api",
  caFile: "/etc/ssl/my-ca.pem",
  timeoutMs: 10_000,
});
const client2 = await rvault.client({ url: "https://vault.example" }); // configuration, URL overridden
```

A client holds no connection and can be shared.

### Configuration

| Setting               | Option      | Environment  | `client.toml` | Default                  |
| --------------------- | ----------- | ------------ | ------------- | ------------------------ |
| server URL            | `url`       | `RVAULT_URL` | `url`         | `http://localhost:12345` |
| private key file      | `key`       | `RVAULT_KEY` | `key`         | none                     |
| extra CA bundle (PEM) | `caFile`    | `RVAULT_CA`  | `ca`          | none                     |
| timeout per request   | `timeoutMs` |              |               | 30 000 ms                |

Options win over the environment, which wins over the file
(`$XDG_CONFIG_HOME/rvault/client.toml`, default
`~/.config/rvault/client.toml`):

```toml
url = "https://vault.example"
key = "~/.ssh/rvault_api"
```

Plain `http` is refused except to `localhost`; the client uses no HTTP proxy
(not even with `NODE_USE_ENV_PROXY`) and does not follow redirects.

### Keys

1. With `ssh-agent` running (`SSH_AUTH_SOCK`): the agent key whose public key
   is in `<key>.pub`, or, without `key`, the only supported key of the agent.
2. Otherwise, or if the agent does not hold that key: the private key file
   `key`. Only **unencrypted Ed25519** files can be read directly; load
   passphrase-protected and FIDO keys in the agent (`ssh-add`).

The public key must be registered on the server (admin page **API keys**),
with the `read` permission (GET only) or `read-write`.

### Errors

All errors extend `rvault.RvaultError`:

| Class                                      | When                                                                 |
| ------------------------------------------ | -------------------------------------------------------------------- |
| `rvault.NotFoundError`                     | 404: no such credential                                              |
| `rvault.UnauthorizedError`                 | 401: key unknown, revoked or expired, or clock off by more than 60 s |
| `rvault.ForbiddenError`                    | 403: read-only key                                                   |
| `rvault.APIError`                          | any other non-2xx response (`.status`); parent of the three above    |
| `rvault.ConfigError`                       | invalid URL or configuration file                                    |
| `rvault.KeyLoadError`, `rvault.AgentError` | the key cannot be loaded or used                                     |
| `rvault.RvaultError`                       | network and TLS errors                                               |

```ts
let secret: string | undefined;
try {
  secret = await client.raw("MyWebService");
} catch (e) {
  if (!(e instanceof rvault.NotFoundError)) throw e;
}
```

## Development

```sh
cd clients/node
npm install
npm run check      # ESLint (typescript-eslint strict, type-checked) + Prettier + tests
npm test           # tests only (node:test)
npm run format     # Prettier
npm run build      # dist/
npm pack           # rvault-<version>.tgz
```

The tests check the shared test vectors (`spec/test-vectors.json`), sign
through a real `ssh-agent`, verify signatures with `ssh-keygen`, and run the
client against a real `rvaultd` built from this repository with `go` (skipped
without `go`, or with `RVAULT_SKIP_INTEGRATION=1`).

Releases are tagged `node/v<version>`.
