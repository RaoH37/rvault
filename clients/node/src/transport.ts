/** Sends signed requests (spec/PROTOCOL.md, sections 2 and 3). */

import { readFileSync } from "node:fs";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { rootCertificates } from "node:tls";

import { APIError, ConfigError, RvaultError } from "./errors.js";
import type { Signer } from "./keys.js";
import * as signature from "./signature.js";

/** Bound on responses: the largest credential plus JSON overhead. */
export const MAX_RESPONSE = 8 * 1024 * 1024;
const METHODS = new Set(["GET", "POST", "PUT", "DELETE"]);

const loopback = new BlockList();
loopback.addSubnet("127.0.0.0", 8, "ipv4");
loopback.addAddress("::1", "ipv6");

/** Validates a server URL: scheme://host[:port], plain http only to loopback. */
export function parseURL(url: string): URL {
  let u: URL;
  try {
    u = new URL(url);
  } catch (e) {
    throw new ConfigError(`invalid server URL ${JSON.stringify(url)}: expected http(s)://host[:port]`, { cause: e });
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || u.hostname === "") {
    throw new ConfigError(`invalid server URL ${JSON.stringify(url)}: expected http(s)://host[:port]`);
  }
  if (u.username !== "" || u.password !== "" || u.search !== "" || u.hash !== "" || u.pathname !== "/") {
    throw new ConfigError(`invalid server URL ${JSON.stringify(url)}: expected scheme://host[:port], without path`);
  }
  if (u.protocol === "http:" && !isLoopback(bareHost(u))) {
    throw new ConfigError(`refusing plain HTTP to ${bareHost(u)}: secrets would travel in clear text, use https`);
  }
  return u;
}

function isLoopback(host: string): boolean {
  if (host === "localhost") {
    return true;
  }
  const family = isIP(host);
  return family !== 0 && loopback.check(host, family === 4 ? "ipv4" : "ipv6");
}

/** The host name without IPv6 brackets. */
function bareHost(u: URL): string {
  return u.hostname.replace(/^\[|\]$/g, "");
}

/**
 * Opens a new connection for each request: no keep-alive, no HTTP proxy,
 * certificates verified, redirects not followed.
 */
export class Transport {
  readonly #url: URL;
  readonly #signer: Signer;
  readonly #timeoutMs: number;
  readonly #ca: string[] | undefined;

  constructor(url: URL, signer: Signer, timeoutMs: number, caFile?: string) {
    this.#url = url;
    this.#signer = signer;
    this.#timeoutMs = timeoutMs;
    if (caFile !== undefined) {
      try {
        // Extra CA certificates, on top of the default ones.
        this.#ca = [...rootCertificates, readFileSync(caFile, "utf8")];
      } catch (e) {
        throw new ConfigError(`CA file ${caFile}: ${(e as Error).message}`, { cause: e });
      }
    }
  }

  /**
   * Sends a signed request; path is the escaped request URI. Returns the body
   * of a 2xx response, throws an APIError for other responses.
   */
  async request(method: string, path: string, body?: Uint8Array): Promise<Buffer> {
    const m = method.toUpperCase();
    if (!METHODS.has(m)) {
      throw new TypeError(`unsupported method ${method}`);
    }
    if (!/^\/[\x21-\x7e]*$/.test(path) || path.includes("#")) {
      throw new TypeError(`invalid request path ${JSON.stringify(path)}`);
    }
    const payload = body ?? new Uint8Array();
    const headers: Record<string, string> = {
      Host: this.#url.host,
      "User-Agent": "rvault-node",
      "Content-Digest": signature.digest(payload),
      Authorization: await signature.signRequest(this.#signer, {
        method: m,
        requestUri: path,
        host: this.#url.host,
        body: payload,
      }),
    };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = String(payload.length);
    }
    const { status, data } = await this.#send(m, path, headers, payload);
    if (status < 200 || status > 299) {
      throw APIError.forStatus(status, errorMessage(data));
    }
    return data;
  }

  #send(
    method: string,
    path: string,
    headers: Record<string, string>,
    payload: Uint8Array,
  ): Promise<{ status: number; data: Buffer }> {
    const https = this.#url.protocol === "https:";
    const options = {
      method,
      host: bareHost(this.#url),
      port: this.#url.port === "" ? (https ? 443 : 80) : Number(this.#url.port),
      path,
      headers,
      agent: false as const, // a new connection, never the (possibly proxied) global agent
      timeout: this.#timeoutMs,
      ...(https ? { minVersion: "TLSv1.2" as const, ...(this.#ca === undefined ? {} : { ca: this.#ca }) } : {}),
    };
    const where = `${method} ${this.#url.origin}${path}`;
    return new Promise((resolve, reject) => {
      const onResponse = (res: IncomingMessage): void => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_RESPONSE) {
            req.destroy(new RvaultError("response too large"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          resolve({ status: res.statusCode ?? 0, data: Buffer.concat(chunks) });
        });
        res.on("error", (e) => {
          reject(wrap(e, where));
        });
      };
      const req = https ? httpsRequest(options, onResponse) : httpRequest(options, onResponse);
      req.on("timeout", () => req.destroy(new RvaultError(`${where}: timeout`)));
      req.on("error", (e) => {
        reject(wrap(e, where));
      });
      req.end(payload.length > 0 ? payload : undefined);
    });
  }
}

function wrap(e: Error, where: string): RvaultError {
  return e instanceof RvaultError ? e : new RvaultError(`${where}: ${e.message}`, { cause: e });
}

function errorMessage(data: Buffer): string | undefined {
  try {
    const parsed: unknown = JSON.parse(data.toString("utf8"));
    if (typeof parsed === "object" && parsed !== null && "error" in parsed) {
      return String(parsed.error);
    }
    return undefined;
  } catch {
    const text = data.toString("utf8").trim().slice(0, 200);
    return text === "" ? undefined : text;
  }
}
