/** Client of the rvault API. */

import { basename } from "node:path";
import { inspect } from "node:util";

import * as config from "./config.js";
import { Credential } from "./credential.js";
import type { Signer } from "./keys.js";
import { credentialPath, idPath } from "./paths.js";
import { loadSigner } from "./signer.js";
import { Transport, parseURL } from "./transport.js";

/** Default timeout of each request, in milliseconds. */
export const DEFAULT_TIMEOUT_MS = 30_000;

/** Options of new Client. */
export interface ClientOptions {
  /** scheme://host[:port]; plain http only to loopback. Default http://localhost:12345. */
  url?: string;
  /** Signs the requests: see Client.create and Client.fromConfig to load a key. */
  signer: Signer;
  /** Extra trusted CA certificates (PEM file). */
  caFile?: string;
  /** Timeout of each request, in milliseconds (default 30 s). */
  timeoutMs?: number;
}

/** Options of Client.create: a private key file or ssh-agent instead of a signer. */
export interface CreateOptions extends Omit<ClientOptions, "signer"> {
  /** Private key file ("~/" expanded); with ssh-agent, its .pub selects the agent key. */
  key?: string;
  /** ssh-agent socket (default $SSH_AUTH_SOCK; "" disables the agent). */
  agentSocket?: string;
  /** Replaces key and ssh-agent. */
  signer?: Signer;
}

/** Options of Client.fromConfig: settings that override the configuration. */
export interface FromConfigOptions extends Partial<CreateOptions> {
  /** Configuration file (default ~/.config/rvault/client.toml, read if it exists). */
  path?: string;
  /** Environment (default process.env): RVAULT_URL, RVAULT_KEY, RVAULT_CA, SSH_AUTH_SOCK, XDG_CONFIG_HOME. */
  env?: config.Env;
}

/** Fields of a credential to create, or to replace with update. */
export interface CredentialInput {
  name: string;
  /** The secret. */
  content: string;
  description?: string;
  /** txt, json, yaml, toml, env or pem; when empty, deduced by the server from filename, else txt. */
  format?: string;
}

/**
 * Client of the rvault API: every request is signed with an SSH key
 * (spec/PROTOCOL.md). A client holds no connection: it can be shared.
 *
 * ```ts
 * const client = await rvault.client(); // RVAULT_URL, RVAULT_KEY...
 * await client.raw("my-service");      // the secret
 * ```
 */
export class Client {
  /** The server base URL. */
  readonly url: URL;
  readonly #signer: Signer;
  readonly #transport: Transport;

  constructor(options: ClientOptions) {
    this.url = parseURL(options.url ?? config.DEFAULT_URL);
    this.#signer = options.signer;
    this.#transport = new Transport(
      this.url,
      this.#signer,
      options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
      config.expandHome(options.caFile),
    );
  }

  /** Creates a client with explicit settings, loading the key (key file or ssh-agent). */
  static async create(options: CreateOptions = {}): Promise<Client> {
    const { key, agentSocket, signer, ...rest } = options;
    return new Client({ ...rest, signer: signer ?? (await loadSigner(config.expandHome(key), agentSocket)) });
  }

  /** Creates a client with the configuration of the rvault command, overridden by options. */
  static async fromConfig(options: FromConfigOptions = {}): Promise<Client> {
    const { path, env = process.env, ...overrides } = options;
    const cfg = config.load(path, env);
    const merged: CreateOptions = { url: cfg.url, agentSocket: env.SSH_AUTH_SOCK ?? "" };
    if (cfg.key !== undefined) {
      merged.key = cfg.key;
    }
    if (cfg.ca !== undefined) {
      merged.caFile = cfg.ca;
    }
    return Client.create({ ...merged, ...withoutUndefined(overrides) });
  }

  /** Returns all credentials, without their content. */
  async list(): Promise<Credential[]> {
    const data = await this.#json("GET", "/credentials");
    if (!Array.isArray(data)) {
      throw new TypeError("invalid credential list in the response");
    }
    return data.map((c) => Credential.fromAPI(c));
  }

  /** Returns the credential designated by ref (id or name), with its content. */
  async get(ref: string | number): Promise<Credential> {
    return Credential.fromAPI(await this.#json("GET", credentialPath(ref)));
  }

  /** Returns the secret alone of the credential designated by ref (id or name). */
  async raw(ref: string | number): Promise<string> {
    return (await this.request("GET", credentialPath(ref, "/raw"))).toString("utf8");
  }

  /**
   * Creates a credential. Without format, the server deduces it from the
   * extension of filename (the file content was read from), else uses txt.
   */
  async create(input: CredentialInput & { filename?: string }): Promise<Credential> {
    const body: Record<string, string> = body_(input);
    if (input.filename !== undefined && input.filename !== "") {
      body.filename = basename(input.filename);
    }
    return Credential.fromAPI(await this.#json("POST", "/credentials", body));
  }

  /** Replaces every field of the credential id. */
  async update(id: number, input: CredentialInput): Promise<Credential> {
    return Credential.fromAPI(await this.#json("PUT", idPath(id), body_(input)));
  }

  /** Deletes the credential id. */
  async delete(id: number): Promise<void> {
    await this.request("DELETE", idPath(id));
  }

  /**
   * Sends a signed request; path is the escaped request URI, e.g. "/by-name/my%20db".
   * Returns the body of a 2xx response; throws an APIError for other responses.
   */
  request(method: string, path: string, body?: Uint8Array): Promise<Buffer> {
    return this.#transport.request(method, path, body);
  }

  async #json(method: string, path: string, body?: Record<string, string>): Promise<unknown> {
    const payload = body === undefined ? undefined : Buffer.from(JSON.stringify(body));
    return JSON.parse((await this.request(method, path, payload)).toString("utf8"));
  }

  [inspect.custom](): string {
    return `Client <${this.url.origin} key=${this.#signer.publicKey.fingerprint}>`;
  }
}

function body_(input: CredentialInput): Record<string, string> {
  return {
    name: input.name,
    description: input.description ?? "",
    format: input.format ?? "",
    credentials: input.content,
  };
}

function withoutUndefined<T extends object>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>;
}
