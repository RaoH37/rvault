/** A minimal ssh-agent client (draft-miller-ssh-agent): lists keys and signs. */

import { createConnection } from "node:net";

import { AgentError } from "./errors.js";
import { ALLOWED_TYPES, PublicKey } from "./keys.js";
import * as wire from "./wire.js";

const FAILURE = 5;
const REQUEST_IDENTITIES = 11;
const IDENTITIES_ANSWER = 12;
const SIGN_REQUEST = 13;
const SIGN_RESPONSE = 14;
const MAX_MESSAGE = 256 * 1024;
const TIMEOUT_MS = 30_000;

/**
 * Client of the ssh-agent listening on socketPath. Each call opens its own
 * connection, so an Agent can be shared.
 */
export class Agent {
  constructor(readonly socketPath: string) {}

  /** Returns the keys of the agent whose type is supported. */
  async keys(): Promise<PublicKey[]> {
    const answer = await this.#call(Buffer.from([REQUEST_IDENTITIES]), IDENTITIES_ANSWER);
    try {
      const reader = new wire.Reader(answer);
      const keys: PublicKey[] = [];
      for (let n = reader.uint32(); n > 0; n--) {
        const blob = reader.string();
        const comment = reader.string().toString();
        const type = new wire.Reader(blob).string().toString();
        if (ALLOWED_TYPES.includes(type)) {
          keys.push(new PublicKey(type, blob, comment));
        }
      }
      return keys;
    } catch (e) {
      throw new AgentError("malformed ssh-agent answer", { cause: e });
    }
  }

  /** Returns the SSH signature of data by key (the private key never leaves the agent). */
  async sign(key: PublicKey, data: Uint8Array): Promise<Buffer> {
    const request = Buffer.concat([
      Buffer.from([SIGN_REQUEST]),
      wire.string(key.blob),
      wire.string(data),
      wire.uint32(0),
    ]);
    const answer = await this.#call(request, SIGN_RESPONSE);
    try {
      return new wire.Reader(answer).string();
    } catch (e) {
      throw new AgentError("malformed ssh-agent answer", { cause: e });
    }
  }

  /** Sends request and returns the payload of the answer of type expected. */
  async #call(request: Buffer, expected: number): Promise<Buffer> {
    const answer = await exchange(this.socketPath, wire.string(request));
    const type = answer[0];
    if (type === FAILURE) {
      throw new AgentError("ssh-agent refused the request");
    }
    if (type !== expected) {
      throw new AgentError(`unexpected ssh-agent answer ${String(type)}`);
    }
    return answer.subarray(1);
  }
}

/** Writes message to the agent and reads one answer. */
function exchange(socketPath: string, message: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const sock = createConnection(socketPath);
    let data = Buffer.alloc(0);
    const fail = (err: Error): void => {
      sock.destroy();
      reject(
        err instanceof AgentError ? err : new AgentError(`ssh-agent (${socketPath}): ${err.message}`, { cause: err }),
      );
    };
    sock.setTimeout(TIMEOUT_MS, () => {
      fail(new Error("timeout"));
    });
    sock.on("error", fail);
    sock.on("connect", () => sock.write(message));
    sock.on("data", (chunk: Buffer) => {
      data = Buffer.concat([data, chunk]);
      if (data.length < 4) {
        return;
      }
      const length = data.readUInt32BE();
      if (length === 0 || length > MAX_MESSAGE) {
        fail(new AgentError("ssh-agent answer too large"));
      } else if (data.length >= 4 + length) {
        sock.end();
        resolve(data.subarray(4, 4 + length));
      }
    });
    sock.on("end", () => {
      fail(new AgentError("ssh-agent closed the connection"));
    });
  });
}
