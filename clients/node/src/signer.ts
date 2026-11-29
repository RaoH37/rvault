/** Choice of the key that signs API requests (spec/PROTOCOL.md, section 6). */

import { existsSync } from "node:fs";
import { inspect } from "node:util";

import { Agent } from "./agent.js";
import { AgentError, KeyLoadError } from "./errors.js";
import { Ed25519Key, PublicKey, type Signer } from "./keys.js";

/** Signs with a key held by ssh-agent. */
export class AgentSigner implements Signer {
  constructor(
    readonly agent: Agent,
    readonly publicKey: PublicKey,
  ) {}

  sign(data: Uint8Array): Promise<Buffer> {
    return this.agent.sign(this.publicKey, data);
  }

  [inspect.custom](): string {
    return `AgentSigner <${this.publicKey.fingerprint} via ssh-agent>`;
  }
}

/**
 * Returns the signer to use:
 *
 * - with ssh-agent running (agentSocket, default $SSH_AUTH_SOCK), the agent
 *   key matching keyPath (its .pub file), or the only supported key of the
 *   agent when keyPath is undefined;
 * - otherwise, or if the agent does not hold the key, the private key file
 *   keyPath (unencrypted Ed25519; other keys must be in the agent).
 */
export async function loadSigner(
  keyPath: string | undefined,
  agentSocket: string | undefined = process.env.SSH_AUTH_SOCK,
): Promise<Signer> {
  const path = keyPath === "" ? undefined : keyPath;
  const signer = await fromAgent(path, agentSocket);
  if (signer !== undefined) {
    return signer;
  }
  if (path === undefined) {
    throw new KeyLoadError(
      "no key: set key (or RVAULT_KEY, or key in the client configuration), or load the key in ssh-agent",
    );
  }
  return Ed25519Key.read(path.replace(/\.pub$/, ""));
}

async function fromAgent(path: string | undefined, agentSocket: string | undefined): Promise<Signer | undefined> {
  if (agentSocket === undefined || agentSocket === "") {
    return undefined;
  }
  const want = wantedKey(path);
  if (path !== undefined && want === undefined) {
    return undefined; // no .pub file: the agent key cannot be selected
  }
  const agent = new Agent(agentSocket);
  let keys: PublicKey[];
  try {
    keys = await agent.keys();
  } catch (e) {
    if (path === undefined || !(e instanceof AgentError)) {
      throw e;
    }
    return undefined; // the agent is unusable: fall back to the key file
  }
  if (want !== undefined) {
    return keys.some((k) => k.equals(want)) ? new AgentSigner(agent, want) : undefined;
  }
  const [only, ...others] = keys;
  if (only === undefined) {
    throw new KeyLoadError("ssh-agent has no supported key");
  }
  if (others.length > 0) {
    throw new KeyLoadError("ssh-agent holds several supported keys: choose one with key");
  }
  return new AgentSigner(agent, only);
}

/** The public key of path (path.pub, or path if it is a .pub file); undefined without .pub file. */
function wantedKey(path: string | undefined): PublicKey | undefined {
  if (path === undefined) {
    return undefined;
  }
  const isPub = path.endsWith(".pub");
  const pub = isPub ? path : `${path}.pub`;
  if (!isPub && !existsSync(pub)) {
    return undefined;
  }
  return PublicKey.read(pub);
}
