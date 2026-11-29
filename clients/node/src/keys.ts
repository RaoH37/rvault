/** OpenSSH public keys and Ed25519 private keys. */

import { createHash, createPrivateKey, sign, type KeyObject } from "node:crypto";
import { readFileSync } from "node:fs";
import { inspect } from "node:util";

import { KeyLoadError } from "./errors.js";
import * as wire from "./wire.js";

/** Key types accepted by the server. */
export const ALLOWED_TYPES: readonly string[] = ["ssh-ed25519", "sk-ssh-ed25519@openssh.com"];

/** DER prefix of an Ed25519 PKCS#8 private key, before the 32-byte seed (RFC 8410). */
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const PEM = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END OPENSSH PRIVATE KEY-----/;
const MAGIC = Buffer.from("openssh-key-v1\0");

/** An OpenSSH public key. */
export class PublicKey {
  constructor(
    readonly type: string,
    readonly blob: Buffer,
    readonly comment = "",
  ) {}

  /** Parses an authorized_keys line: "ssh-ed25519 AAAA... comment". */
  static parse(line: string): PublicKey {
    const [type, data, ...rest] = line.trim().split(/\s+/);
    if (type === undefined || data === undefined || !/^[A-Za-z0-9+/]+={0,2}$/.test(data)) {
      throw new KeyLoadError("not an OpenSSH public key");
    }
    const blob = Buffer.from(data, "base64");
    let embedded: string;
    try {
      embedded = new wire.Reader(blob).string().toString();
    } catch {
      throw new KeyLoadError("malformed public key");
    }
    if (embedded !== type) {
      throw new KeyLoadError("malformed public key");
    }
    if (!ALLOWED_TYPES.includes(type)) {
      throw new KeyLoadError(`key type ${type} is not supported (use ${ALLOWED_TYPES.join(" or ")})`);
    }
    return new PublicKey(type, blob, rest.join(" "));
  }

  /** Reads a .pub file. */
  static read(path: string): PublicKey {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (e) {
      throw new KeyLoadError(`read public key: ${(e as Error).message}`, { cause: e });
    }
    return PublicKey.parse(text);
  }

  /** The fingerprint as printed by ssh-keygen -l: "SHA256:...". */
  get fingerprint(): string {
    return "SHA256:" + createHash("sha256").update(this.blob).digest("base64").replace(/=+$/, "");
  }

  /** Keys are equal when their blobs are: the comment does not count. */
  equals(other: PublicKey): boolean {
    return this.blob.equals(other.blob);
  }

  /** The authorized_keys line, without comment. */
  toString(): string {
    return `${this.type} ${this.blob.toString("base64")}`;
  }
}

/** Something that signs with an SSH key: a key file or ssh-agent. */
export interface Signer {
  readonly publicKey: PublicKey;
  /** Returns the SSH signature of data. */
  sign(data: Uint8Array): Buffer | Promise<Buffer>;
}

/** An unencrypted Ed25519 private key, which signs locally. */
export class Ed25519Key implements Signer {
  readonly publicKey: PublicKey;
  readonly #key: KeyObject;

  private constructor(key: KeyObject, comment: string) {
    this.#key = key;
    const jwk = key.export({ format: "jwk" });
    if (jwk.x === undefined) {
      throw new KeyLoadError("cannot read the Ed25519 public key");
    }
    const raw = Buffer.from(jwk.x, "base64url");
    this.publicKey = new PublicKey(
      "ssh-ed25519",
      Buffer.concat([wire.string("ssh-ed25519"), wire.string(raw)]),
      comment,
    );
  }

  /** Builds a key from its 32-byte seed. */
  static fromSeed(seed: Uint8Array, comment = ""): Ed25519Key {
    if (seed.length !== 32) {
      throw new KeyLoadError("an Ed25519 seed has 32 bytes");
    }
    const key = createPrivateKey({ key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]), format: "der", type: "pkcs8" });
    return new Ed25519Key(key, comment);
  }

  /** Reads an OpenSSH private key file; see parse. */
  static read(path: string): Ed25519Key {
    let text: string;
    try {
      text = readFileSync(path, "utf8");
    } catch (e) {
      throw new KeyLoadError(`read private key: ${(e as Error).message}`, { cause: e });
    }
    return Ed25519Key.parse(text, path);
  }

  /**
   * Parses an OpenSSH private key ("-----BEGIN OPENSSH PRIVATE KEY-----").
   * Encrypted keys and FIDO keys cannot be used directly: load them in ssh-agent.
   */
  static parse(pem: string, path = "the key"): Ed25519Key {
    const { seed, comment, pub } = parseOpenSSH(pem, path);
    const key = Ed25519Key.fromSeed(seed, comment);
    if (!key.publicKey.blob.subarray(-32).equals(pub)) {
      throw new KeyLoadError(`${path}: public and private keys do not match`);
    }
    return key;
  }

  /** Returns the SSH signature of data: string "ssh-ed25519" + string(signature). */
  sign(data: Uint8Array): Buffer {
    return Buffer.concat([wire.string("ssh-ed25519"), wire.string(sign(null, data, this.#key))]);
  }

  /** Shows the fingerprint, never the key. */
  [inspect.custom](): string {
    return `Ed25519Key <${this.publicKey.fingerprint}>`;
  }

  toJSON(): string {
    return this.publicKey.fingerprint;
  }
}

interface OpenSSHKey {
  seed: Buffer;
  comment: string;
  pub: Buffer;
}

/** Reads the unencrypted, single-key OpenSSH private key format (PROTOCOL.key in the OpenSSH sources). */
function parseOpenSSH(pem: string, path: string): OpenSSHKey {
  const body = PEM.exec(pem)?.[1];
  if (body === undefined) {
    throw new KeyLoadError(`${path}: not an OpenSSH private key (expected -----BEGIN OPENSSH PRIVATE KEY-----)`);
  }
  try {
    const reader = new wire.Reader(Buffer.from(body.replace(/\s+/g, ""), "base64"));
    if (!reader.read(MAGIC.length).equals(MAGIC)) {
      throw new KeyLoadError(`${path}: not an OpenSSH private key`);
    }
    if (reader.string().toString() !== "none") {
      throw new KeyLoadError(`${path} is encrypted: load it in ssh-agent (ssh-add ${path})`);
    }
    reader.string(); // KDF name
    reader.string(); // KDF options
    if (reader.uint32() !== 1) {
      throw new KeyLoadError(`${path}: several keys in one file are not supported`);
    }
    reader.string(); // public key
    return ed25519(new wire.Reader(reader.string()), path);
  } catch (e) {
    if (e instanceof KeyLoadError) {
      throw e;
    }
    throw new KeyLoadError(`${path}: malformed OpenSSH private key`, { cause: e });
  }
}

function ed25519(reader: wire.Reader, path: string): OpenSSHKey {
  if (reader.uint32() !== reader.uint32()) {
    throw new KeyLoadError(`${path}: malformed OpenSSH private key`);
  }
  const type = reader.string().toString();
  if (type.startsWith("sk-")) {
    throw new KeyLoadError(`${path} is a FIDO key: load it in ssh-agent (ssh-add ${path})`);
  }
  if (type !== "ssh-ed25519") {
    throw new KeyLoadError(`${path}: key type ${type} is not supported (use ssh-ed25519)`);
  }
  const pub = reader.string();
  const secret = reader.string();
  if (secret.length !== 64 || !secret.subarray(32).equals(pub)) {
    throw new KeyLoadError(`${path}: malformed Ed25519 key`);
  }
  return { seed: secret.subarray(0, 32), comment: reader.string().toString(), pub };
}
