/** The request signature of spec/PROTOCOL.md (rvault-sig-v1). */

import { createHash, randomBytes } from "node:crypto";

import type { Signer } from "./keys.js";
import * as wire from "./wire.js";

export const VERSION = "rvault-sig-v1";
export const NAMESPACE = "rvault-api";
export const HASH_ALGORITHM = "sha512";
const MAGIC = Buffer.from("SSHSIG");

/** What is signed of an HTTP request: requestUri is the path and query exactly as sent. */
export interface Request {
  method: string;
  requestUri: string;
  host: string;
  body: Uint8Array;
}

/** The parameters of the Authorization header, besides the signature. */
export interface Params {
  keyId: string;
  timestamp: number;
  nonce: string;
}

/** Returns the body digest: "sha-256=:<base64>:". */
export function digest(body: Uint8Array): string {
  return `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;
}

/** Lower-cases a Host header value and strips its port, IPv6 brackets and trailing dot. */
export function normalizeHost(host: string): string {
  const m = /^\[([^\]]*)\]:[^:]*$/.exec(host) ?? /^([^:[\]]*):[^:]*$/.exec(host);
  const h = m?.[1] ?? host;
  return h
    .replace(/^\[+|\]+$/g, "")
    .replace(/\.$/, "")
    .toLowerCase();
}

/** Returns the string to sign. */
export function canonical(request: Request, params: Params): string {
  return [
    VERSION,
    request.method.toUpperCase(),
    request.requestUri,
    normalizeHost(request.host),
    String(params.timestamp),
    params.nonce,
    params.keyId,
    digest(request.body),
  ].join("\n");
}

/** Returns what the key signs: the SSHSIG pre-image of message. */
export function signedData(message: Uint8Array | string): Buffer {
  return Buffer.concat([
    MAGIC,
    wire.string(NAMESPACE),
    wire.string(""),
    wire.string(HASH_ALGORITHM),
    wire.string(createHash("sha512").update(message).digest()),
  ]);
}

/** Returns the binary SSHSIG blob of message signed by signer. */
export async function sshsig(signer: Signer, message: Uint8Array | string): Promise<Buffer> {
  const signature = await signer.sign(signedData(message));
  return Buffer.concat([
    MAGIC,
    wire.uint32(1),
    wire.string(signer.publicKey.blob),
    wire.string(NAMESPACE),
    wire.string(""),
    wire.string(HASH_ALGORITHM),
    wire.string(signature),
  ]);
}

/** Returns the Authorization header value. */
export function authorization(params: Params, signature: Uint8Array): string {
  const sig = Buffer.from(signature).toString("base64");
  return `Signature keyid="${params.keyId}", ts="${String(params.timestamp)}", nonce="${params.nonce}", sig="${sig}"`;
}

/** Returns a random nonce (24 characters, base64url). */
export function newNonce(): string {
  return randomBytes(18).toString("base64url");
}

/** Signs request with signer (a key file or ssh-agent); returns the Authorization header value. */
export async function signRequest(
  signer: Signer,
  request: Request,
  timestamp: number = Math.floor(Date.now() / 1000),
  nonce: string = newNonce(),
): Promise<string> {
  const params: Params = { keyId: signer.publicKey.fingerprint, timestamp, nonce };
  return authorization(params, await sshsig(signer, canonical(request, params)));
}
