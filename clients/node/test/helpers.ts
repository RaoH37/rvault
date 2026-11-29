import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { Ed25519Key } from "../src/index.js";

/** The repository root: the directory holding spec/test-vectors.json. */
export const REPO = ((): string => {
  for (let dir = import.meta.dirname; dir !== dirname(dir); dir = dirname(dir)) {
    if (existsSync(join(dir, "spec", "test-vectors.json"))) {
      return dir;
    }
  }
  throw new Error("spec/test-vectors.json not found");
})();

export interface RequestVector {
  description: string;
  method: string;
  request_uri: string;
  host: string;
  timestamp: number;
  nonce: string;
  body: string;
  body_digest: string;
  canonical: string;
  signed_data_hex: string;
  signature: string;
  authorization: string;
}

export interface Vectors {
  version: string;
  namespace: string;
  key: { ed25519_seed_hex: string; private_key_openssh: string; public_key: string; fingerprint: string };
  digests: { body: string; digest: string }[];
  hosts: { host: string; normalized: string }[];
  credential_paths: { ref: string; suffix: string; path: string }[];
  requests: RequestVector[];
}

export const vectors = JSON.parse(readFileSync(join(REPO, "spec", "test-vectors.json"), "utf8")) as Vectors;

export const vectorKey = Ed25519Key.parse(vectors.key.private_key_openssh);

/** Whether command is in PATH. */
export function has(command: string): boolean {
  try {
    execFileSync("sh", ["-c", `command -v ${command}`], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}
