import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";

import { ConfigError, DEFAULT_URL, defaultConfigPath, loadConfig } from "../src/index.js";
import * as toml from "../src/toml.js";

function write(path: string, content: string): string {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
  return path;
}

test("TOML: strings and comments", () => {
  const text = [
    "# client configuration",
    'url = "https://vault.example"   # trailing comment',
    "key = '~/.ssh/rvault_api'",
    'ca="C:\\\\certs\\\\ca.pem \\u00e9\\U0001F600\\t"',
  ].join("\n");
  assert.deepEqual(
    toml.parse(text),
    new Map([
      ["url", "https://vault.example"],
      ["key", "~/.ssh/rvault_api"],
      ["ca", "C:\\certs\\ca.pem é😀\t"],
    ]),
  );
});

test("TOML: refuses what it does not understand", () => {
  for (const text of [
    "[section]",
    "url = 1",
    'url = "a',
    "url = 'a",
    'url = "a" b',
    "url",
    'url = "\\q"',
    'url = "a"\nurl = "b"',
    'url = """a"""',
    'url = ["a"]',
    '"url" = "a"',
    'url = "\\uD800"',
  ]) {
    assert.throws(() => toml.parse(text), ConfigError, text);
  }
});

test("defaults without file", () => {
  const dir = mkdtempSync(join(tmpdir(), "rvault-config-"));
  assert.deepEqual(loadConfig(undefined, { XDG_CONFIG_HOME: dir }), { url: DEFAULT_URL });
});

test("environment wins over the file", () => {
  const dir = mkdtempSync(join(tmpdir(), "rvault-config-"));
  write(
    join(dir, "rvault", "client.toml"),
    'url = "https://file.example"\nkey = "~/.ssh/rvault_api"\nca = "/etc/ca.pem"\n',
  );
  const cfg = loadConfig(undefined, { XDG_CONFIG_HOME: dir, RVAULT_URL: "https://env.example", RVAULT_CA: "" });
  assert.deepEqual(cfg, { url: "https://env.example", key: join(homedir(), ".ssh/rvault_api"), ca: "/etc/ca.pem" });
});

test("an explicit path must exist", () => {
  const dir = mkdtempSync(join(tmpdir(), "rvault-config-"));
  assert.throws(() => loadConfig(join(dir, "missing.toml"), {}), ConfigError);
});

test("unknown key", () => {
  const dir = mkdtempSync(join(tmpdir(), "rvault-config-"));
  const path = write(join(dir, "other.toml"), 'url = "https://x.example"\nproxy = "y"\n');
  assert.throws(() => loadConfig(path, {}), { name: "ConfigError", message: /unknown key "proxy"/ });
});

test("default path", () => {
  assert.equal(defaultConfigPath({ XDG_CONFIG_HOME: "/xdg" }), "/xdg/rvault/client.toml");
  assert.equal(defaultConfigPath({ XDG_CONFIG_HOME: "relative" }), join(homedir(), ".config/rvault/client.toml"));
});
