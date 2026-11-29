/**
 * Client library of rvault, a credentials vault with an SSH-signed API.
 *
 * ```ts
 * import * as rvault from "rvault";
 *
 * const client = await rvault.client(); // RVAULT_URL, RVAULT_KEY, ~/.config/rvault/client.toml
 * await client.raw("my-service");       // the secret
 * ```
 * @module
 */

import { Client, type FromConfigOptions } from "./client.js";

export { Agent } from "./agent.js";
export {
  Client,
  DEFAULT_TIMEOUT_MS,
  type ClientOptions,
  type CreateOptions,
  type CredentialInput,
  type FromConfigOptions,
} from "./client.js";
export { DEFAULT_URL, defaultPath as defaultConfigPath, load as loadConfig, type Config, type Env } from "./config.js";
export { Credential } from "./credential.js";
export {
  AgentError,
  APIError,
  ConfigError,
  ForbiddenError,
  KeyLoadError,
  NotFoundError,
  RvaultError,
  UnauthorizedError,
} from "./errors.js";
export { Ed25519Key, PublicKey, type Signer } from "./keys.js";
export { credentialPath } from "./paths.js";
export { AgentSigner, loadSigner } from "./signer.js";
export * as signature from "./signature.js";

/** Shortcut for Client.fromConfig. */
export function client(options: FromConfigOptions = {}): Promise<Client> {
  return Client.fromConfig(options);
}
