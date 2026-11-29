// Key files written by ssh-keygen.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { Ed25519Key, KeyLoadError, PublicKey, signature } from "../src/index.js";
import { has } from "./helpers.js";

describe("key files", { skip: !has("ssh-keygen") && "ssh-keygen not found" }, () => {
  const dir = mkdtempSync(join(tmpdir(), "rvault-keys-"));
  after(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function keygen(name: string, type = "ed25519", passphrase = ""): string {
    const path = join(dir, name);
    execFileSync("ssh-keygen", ["-q", "-t", type, "-N", passphrase, "-C", "test", "-f", path]);
    return path;
  }

  test("reads an ssh-keygen key", () => {
    const path = keygen("id");
    const key = Ed25519Key.read(path);
    assert.ok(key.publicKey.equals(PublicKey.read(`${path}.pub`)));
    assert.equal(key.publicKey.comment, "test");
    const fingerprint = execFileSync("ssh-keygen", ["-l", "-f", `${path}.pub`], { encoding: "utf8" }).split(" ")[1];
    assert.equal(key.publicKey.fingerprint, fingerprint);
  });

  test("signature verifies with ssh-keygen", async () => {
    const path = keygen("signer");
    const message = "rvault-sig-v1\nGET\n/credentials";
    const blob = await signature.sshsig(Ed25519Key.read(path), message);
    const sig = join(dir, "sig");
    writeFileSync(sig, `-----BEGIN SSH SIGNATURE-----\n${blob.toString("base64")}\n-----END SSH SIGNATURE-----\n`);
    const signers = join(dir, "signers");
    writeFileSync(signers, `test ${readFileSync(`${path}.pub`, "utf8")}`);
    execFileSync("ssh-keygen", ["-Y", "verify", "-f", signers, "-I", "test", "-n", "rvault-api", "-s", sig], {
      input: message,
      stdio: ["pipe", "ignore", "ignore"],
    });
  });

  test("an encrypted key must be in the agent", () => {
    const path = keygen("enc", "ed25519", "a passphrase");
    assert.throws(() => Ed25519Key.read(path), { name: "KeyLoadError", message: /encrypted: load it in ssh-agent/ });
  });

  test("unsupported key types", () => {
    const path = keygen("ecdsa", "ecdsa");
    assert.throws(() => Ed25519Key.read(path), KeyLoadError);
    assert.throws(() => PublicKey.read(`${path}.pub`), KeyLoadError);
  });

  test("malformed or missing keys", () => {
    assert.throws(() => PublicKey.parse("ssh-ed25519 not-base64!"), KeyLoadError);
    assert.throws(() => PublicKey.parse("ssh-ed25519"), KeyLoadError);
    assert.throws(() => Ed25519Key.parse("garbage"), KeyLoadError);
    assert.throws(() => Ed25519Key.read(join(dir, "missing")), KeyLoadError);
    assert.throws(() => PublicKey.read(join(dir, "missing.pub")), KeyLoadError);
  });

  test("inspection never shows the private key", async () => {
    const { inspect } = await import("node:util");
    const key = Ed25519Key.read(keygen("shown"));
    assert.match(inspect(key), /^Ed25519Key <SHA256:/);
    assert.equal(JSON.stringify(key), JSON.stringify(key.publicKey.fingerprint));
  });
});
