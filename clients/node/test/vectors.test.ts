// Checks the implementation against the shared test vectors of spec/test-vectors.json.
import assert from "node:assert/strict";
import { test } from "node:test";

import { credentialPath, Ed25519Key, PublicKey, signature } from "../src/index.js";
import { vectorKey, vectors, type RequestVector } from "./helpers.js";

function request(v: RequestVector): signature.Request {
  return { method: v.method, requestUri: v.request_uri, host: v.host, body: Buffer.from(v.body) };
}

function params(v: RequestVector): signature.Params {
  return { keyId: vectors.key.fingerprint, timestamp: v.timestamp, nonce: v.nonce };
}

test("protocol identifiers", () => {
  assert.equal(signature.VERSION, vectors.version);
  assert.equal(signature.NAMESPACE, vectors.namespace);
});

test("private key matches the seed", () => {
  const seeded = Ed25519Key.fromSeed(Buffer.from(vectors.key.ed25519_seed_hex, "hex"));
  assert.ok(seeded.publicKey.equals(vectorKey.publicKey));
  assert.equal(vectorKey.publicKey.comment, "rvault-test-vector");
});

test("public key and fingerprint", () => {
  assert.ok(PublicKey.parse(vectors.key.public_key).equals(vectorKey.publicKey));
  assert.equal(vectorKey.publicKey.fingerprint, vectors.key.fingerprint);
});

test("digests", () => {
  for (const v of vectors.digests) {
    assert.equal(signature.digest(Buffer.from(v.body)), v.digest, v.body);
  }
});

test("hosts", () => {
  for (const v of vectors.hosts) {
    assert.equal(signature.normalizeHost(v.host), v.normalized, v.host);
  }
});

test("credential paths", () => {
  for (const v of vectors.credential_paths) {
    assert.equal(credentialPath(v.ref, v.suffix), v.path, v.ref);
  }
});

test("canonical strings", () => {
  for (const v of vectors.requests) {
    assert.equal(signature.canonical(request(v), params(v)), v.canonical, v.description);
  }
});

test("signed data", () => {
  for (const v of vectors.requests) {
    assert.equal(signature.signedData(v.canonical).toString("hex"), v.signed_data_hex, v.description);
  }
});

test("signatures", async () => {
  for (const v of vectors.requests) {
    const blob = await signature.sshsig(vectorKey, v.canonical);
    assert.equal(blob.toString("base64"), v.signature, v.description);
  }
});

test("authorization headers", async () => {
  for (const v of vectors.requests) {
    const header = await signature.signRequest(vectorKey, request(v), v.timestamp, v.nonce);
    assert.equal(header, v.authorization, v.description);
  }
});
