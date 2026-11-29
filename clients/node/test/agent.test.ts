// Signing through a real ssh-agent.
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { afterEach, beforeEach, describe, test } from "node:test";

import { AgentError, AgentSigner, Ed25519Key, KeyLoadError, loadSigner, PublicKey, signature } from "../src/index.js";
import { has } from "./helpers.js";

const tools = ["ssh-agent", "ssh-add", "ssh-keygen"].every(has);

describe("ssh-agent", { skip: !tools && "ssh-agent, ssh-add or ssh-keygen not found" }, () => {
  let dir: string;
  let sock: string;
  let agent: ChildProcess;

  beforeEach(async () => {
    dir = mkdtempSync(join(tmpdir(), "rvault-agent-"));
    sock = join(dir, "agent.sock");
    agent = spawn("ssh-agent", ["-D", "-a", sock], { stdio: "ignore" });
    for (let i = 0; i < 50 && !existsSync(sock); i++) {
      await sleep(50);
    }
  });

  afterEach(() => {
    agent.kill();
    rmSync(dir, { recursive: true, force: true });
  });

  function keygen(name: string): string {
    const path = join(dir, name);
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", path]);
    return path;
  }

  function add(path: string): void {
    execFileSync("ssh-add", ["-q", path], { env: { ...process.env, SSH_AUTH_SOCK: sock }, stdio: "ignore" });
  }

  test("agent key matching the key file", async () => {
    const key = keygen("id");
    add(key);
    const signer = await loadSigner(key, sock);
    assert.ok(signer instanceof AgentSigner);
    assert.ok(signer.publicKey.equals(PublicKey.read(`${key}.pub`)));
  });

  test("agent signature matches the key file (Ed25519 is deterministic)", async () => {
    const key = keygen("id");
    add(key);
    const viaAgent = await signature.sshsig(await loadSigner(key, sock), "message");
    assert.ok(viaAgent.equals(await signature.sshsig(Ed25519Key.read(key), "message")));
  });

  test("only key of the agent without key path", async () => {
    const key = keygen("id");
    add(key);
    assert.ok((await loadSigner(undefined, sock)).publicKey.equals(PublicKey.read(`${key}.pub`)));
  });

  test("falls back to the file when the agent lacks the key", async () => {
    assert.ok((await loadSigner(keygen("id"), sock)) instanceof Ed25519Key);
  });

  test("empty agent", async () => {
    await assert.rejects(loadSigner(undefined, sock), { name: "KeyLoadError", message: /no supported key/ });
  });

  test("no agent and no key", async () => {
    await assert.rejects(loadSigner(undefined, join(dir, "none")), AgentError);
    await assert.rejects(loadSigner(undefined, ""), { name: "KeyLoadError", message: /no key/ });
  });

  test("several keys in the agent", async () => {
    add(keygen("a"));
    add(keygen("b"));
    await assert.rejects(loadSigner(undefined, sock), (e: unknown) => {
      assert.ok(e instanceof KeyLoadError);
      assert.match(e.message, /several/);
      return true;
    });
  });
});
