// Runs the client against a real rvaultd, built from this repository with go.
// Skipped without go, or with RVAULT_SKIP_INTEGRATION=1.
import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, openSync, readFileSync, rmSync } from "node:fs";
import { request } from "node:http";
import { createConnection, createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { after, before, describe, test } from "node:test";

import * as rvault from "../src/index.js";
import { has, REPO } from "./helpers.js";

const PASSPHRASE = "integration test passphrase";
const ADMIN_PASSWORD = "integration admin password";

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = createServer();
    srv.listen(0, "127.0.0.1", () => {
      const address = srv.address();
      srv.close(() => {
        if (address === null || typeof address === "string") {
          reject(new Error("no port"));
        } else {
          resolve(address.port);
        }
      });
    });
  });
}

function listening(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const sock = createConnection(port, "127.0.0.1");
    sock.on("connect", () => {
      sock.destroy();
      resolve(true);
    });
    sock.on("error", () => {
      resolve(false);
    });
  });
}

/** A running rvaultd, with an admin session to register keys. */
class Server {
  url = "";
  #admin = 0;
  #cookie = "";
  #proc: ChildProcess | undefined;
  readonly #dir = mkdtempSync(join(tmpdir(), "rvaultd-"));

  async start(): Promise<void> {
    const binary = join(this.#dir, "rvaultd");
    execFileSync("go", ["build", "-o", binary, "./cmd/rvaultd"], { cwd: REPO, stdio: "inherit" });
    const api = await freePort();
    this.#admin = await freePort();
    this.url = `http://127.0.0.1:${String(api)}`;
    const log = openSync(join(this.#dir, "log"), "w");
    this.#proc = spawn(
      binary,
      [
        "-db",
        join(this.#dir, "test.db"),
        "-addr",
        `127.0.0.1:${String(api)}`,
        "-admin-addr",
        `127.0.0.1:${String(this.#admin)}`,
      ],
      { env: { ...process.env, RVAULT_PASSPHRASE: PASSPHRASE }, stdio: ["ignore", log, log] },
    );
    for (let i = 0; i < 100 && !(await listening(this.#admin)); i++) {
      await sleep(100);
    }
    await this.#post("/admin/login", { login: "admin", password: PASSPHRASE });
    const status = await this.#post("/admin/account", {
      login: "admin",
      current_password: PASSPHRASE,
      new_password: ADMIN_PASSWORD,
      confirm_password: ADMIN_PASSWORD,
    });
    assert.equal(status, 303, `admin sign-in: ${readFileSync(join(this.#dir, "log"), "utf8")}`);
  }

  /** Registers a public key line on the admin "API keys" page. */
  async register(publicKey: string, permission: string): Promise<void> {
    const name = `k${randomBytes(4).toString("hex")}`;
    assert.equal(await this.#post("/admin/keys", { name, public_key: publicKey, permission }), 303);
  }

  stop(): void {
    this.#proc?.kill();
    rmSync(this.#dir, { recursive: true, force: true });
  }

  #post(path: string, form: Record<string, string>): Promise<number> {
    const body = new URLSearchParams(form).toString();
    return new Promise((resolve, reject) => {
      const headers: Record<string, string> = { "Content-Type": "application/x-www-form-urlencoded" };
      if (this.#cookie !== "") {
        headers.Cookie = this.#cookie;
      }
      const req = request({ host: "127.0.0.1", port: this.#admin, method: "POST", path, headers }, (res) => {
        for (const cookie of res.headers["set-cookie"] ?? []) {
          if (cookie.startsWith("rvault_admin=")) {
            this.#cookie = cookie.split(";")[0] ?? "";
          }
        }
        res.resume();
        res.on("end", () => {
          resolve(res.statusCode ?? 0);
        });
      });
      req.on("error", reject);
      req.end(body);
    });
  }
}

function unique(name: string): string {
  return `${name}-${randomBytes(4).toString("hex")}`;
}

const skip = !has("go")
  ? "go not found"
  : process.env.RVAULT_SKIP_INTEGRATION
    ? "RVAULT_SKIP_INTEGRATION is set"
    : false;

describe("against rvaultd", { skip }, () => {
  const server = new Server();
  let writer: rvault.Client;

  async function newClient(permission: string): Promise<rvault.Client> {
    const key = rvault.Ed25519Key.fromSeed(randomBytes(32));
    await server.register(key.publicKey.toString(), permission);
    return new rvault.Client({ url: server.url, signer: key });
  }

  before(async () => {
    await server.start();
    writer = await newClient("read-write");
  });
  after(() => {
    server.stop();
  });

  test("create deduces the format from the filename", async () => {
    const created = await writer.create({ name: unique("json"), content: '{"u":"bob"}', filename: "/tmp/db.json" });
    assert.equal(created.format, "json");
    assert.equal(created.content, '{"u":"bob"}');
  });

  test("list omits the content", async () => {
    const created = await writer.create({ name: unique("listed"), content: "secret" });
    const listed = (await writer.list()).find((c) => c.id === created.id);
    assert.equal(listed?.name, created.name);
    assert.equal(listed.content, undefined);
  });

  test("get by name and raw by id", async () => {
    const created = await writer.create({ name: unique("db"), content: "é secret", description: "main" });
    const got = await writer.get(created.name);
    assert.equal(got.description, "main");
    assert.equal(got.content, "é secret");
    assert.ok(got.createdAt instanceof Date && !Number.isNaN(got.createdAt.getTime()));
    assert.equal(await writer.raw(created.id), "é secret");
  });

  test("update replaces every field", async () => {
    const created = await writer.create({ name: unique("upd"), content: "old", description: "old" });
    const updated = await writer.update(created.id, { name: created.name, content: "new", format: "txt" });
    assert.equal(updated.content, "new");
    assert.equal(updated.description, "");
  });

  test("delete", async () => {
    const created = await writer.create({ name: unique("del"), content: "x" });
    await writer.delete(created.id);
    await assert.rejects(writer.get(created.name), rvault.NotFoundError);
  });

  test("names that need escaping", async () => {
    for (const name of [
      ".",
      "..",
      "...",
      "a b",
      "é ✓",
      "a+b",
      "100%",
      "a?b#c",
      "+5",
      "-1",
      "~x",
      "a&b=c;d",
      '"q"',
      "a\\b",
    ]) {
      const created = await writer.create({ name, content: `v-${name}` });
      assert.equal(await writer.raw(name), `v-${name}`, name);
      await writer.delete(created.id);
    }
  });

  test("read-only key", async () => {
    const reader = await newClient("read");
    assert.ok(Array.isArray(await reader.list()));
    await assert.rejects(reader.create({ name: unique("x"), content: "y" }), rvault.ForbiddenError);
  });

  test("unknown key", async () => {
    const stranger = new rvault.Client({ url: server.url, signer: rvault.Ed25519Key.fromSeed(randomBytes(32)) });
    await assert.rejects(stranger.list(), (e: unknown) => {
      assert.ok(e instanceof rvault.UnauthorizedError);
      assert.equal(e.status, 401);
      return true;
    });
  });

  test("validation error", async () => {
    await assert.rejects(writer.create({ name: unique("bad"), content: "{", format: "json" }), (e: unknown) => {
      assert.ok(e instanceof rvault.APIError);
      assert.equal(e.status, 400);
      assert.match(e.message, /invalid JSON/);
      return true;
    });
  });

  test("fromConfig with a key file", { skip: !has("ssh-keygen") && "ssh-keygen not found" }, async () => {
    const dir = mkdtempSync(join(tmpdir(), "rvault-cfg-"));
    const key = join(dir, "id");
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-f", key]);
    await server.register(readFileSync(`${key}.pub`, "utf8"), "read");
    const client = await rvault.client({ env: { XDG_CONFIG_HOME: dir, RVAULT_URL: server.url, RVAULT_KEY: key } });
    assert.ok(Array.isArray(await client.list()));
    rmSync(dir, { recursive: true, force: true });
  });
});
