// Client checks that need no server.
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { inspect } from "node:util";

import * as rvault from "../src/index.js";
import { vectorKey } from "./helpers.js";

test("accepted URLs", () => {
  for (const url of [
    "http://localhost:12345",
    "http://127.0.0.1:12345/",
    "http://[::1]:8080",
    "https://vault.example",
    "https://vault.example:8443",
  ]) {
    assert.equal(new rvault.Client({ url, signer: vectorKey }).url.pathname, "/", url);
  }
});

test("refused URLs", () => {
  for (const url of [
    "http://vault.example",
    "http://192.168.1.2:12345",
    "ftp://localhost",
    "https://",
    "https://u:p@vault.example",
    "https://vault.example/api",
    "https://vault.example?x=1",
    "localhost:12345",
    "",
    "https://vault.example:99999",
  ]) {
    assert.throws(() => new rvault.Client({ url, signer: vectorKey }), rvault.ConfigError, url);
  }
});

test("inspection of a credential hides the secret", () => {
  const now = new Date();
  const credential = new rvault.Credential({
    id: 1,
    name: "db",
    description: "",
    format: "txt",
    content: "s3cr3t",
    createdAt: now,
    updatedAt: now,
  });
  assert.doesNotMatch(inspect(credential), /s3cr3t/);
  assert.doesNotMatch(String(credential), /s3cr3t/);
  assert.equal(credential.content, "s3cr3t");
});

test("inspection of a client shows the key fingerprint", () => {
  assert.match(inspect(new rvault.Client({ url: "http://localhost", signer: vectorKey })), /SHA256:/);
});

test("a key is required", async () => {
  const dir = mkdtempSync(join(tmpdir(), "rvault-client-"));
  await assert.rejects(rvault.client({ env: { XDG_CONFIG_HOME: dir } }), rvault.KeyLoadError);
});

test("invalid requests", async () => {
  const c = new rvault.Client({ url: "http://localhost", signer: vectorKey });
  await assert.rejects(c.request("GET", "credentials"), TypeError);
  await assert.rejects(c.request("GET", "/a b"), TypeError);
  await assert.rejects(c.request("PATCH", "/credentials/1"), TypeError);
  await assert.rejects(c.delete(1.5), TypeError);
});
