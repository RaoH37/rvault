"""Checks the implementation against the shared test vectors of spec/test-vectors.json."""

from __future__ import annotations

import base64
from typing import Any

from rvault import paths, signature
from rvault.keys import Ed25519Key, PublicKey


def requests(vectors: dict[str, Any]) -> list[tuple[dict[str, Any], signature.Request, signature.Params]]:
    """Return each request vector with its Request and Params."""
    return [
        (
            v,
            signature.Request(v["method"], v["request_uri"], v["host"], v["body"].encode()),
            signature.Params(vectors["key"]["fingerprint"], v["timestamp"], v["nonce"]),
        )
        for v in vectors["requests"]
    ]


def test_protocol_identifiers(vectors: dict[str, Any]) -> None:
    assert vectors["version"] == signature.VERSION
    assert vectors["namespace"] == signature.NAMESPACE


def test_private_key_matches_the_seed(vectors: dict[str, Any], vector_key: Ed25519Key) -> None:
    seeded = Ed25519Key.from_seed(bytes.fromhex(vectors["key"]["ed25519_seed_hex"]))
    assert seeded.public_key == vector_key.public_key
    assert vector_key.public_key.comment == "rvault-test-vector"


def test_public_key_and_fingerprint(vectors: dict[str, Any], vector_key: Ed25519Key) -> None:
    assert PublicKey.parse(vectors["key"]["public_key"]) == vector_key.public_key
    assert vector_key.public_key.fingerprint == vectors["key"]["fingerprint"]


def test_digests(vectors: dict[str, Any]) -> None:
    for v in vectors["digests"]:
        assert signature.digest(v["body"].encode()) == v["digest"], v["body"]


def test_hosts(vectors: dict[str, Any]) -> None:
    for v in vectors["hosts"]:
        assert signature.normalize_host(v["host"]) == v["normalized"], v["host"]


def test_credential_paths(vectors: dict[str, Any]) -> None:
    for v in vectors["credential_paths"]:
        assert paths.credential(v["ref"], v["suffix"]) == v["path"], v["ref"]


def test_canonical_strings(vectors: dict[str, Any]) -> None:
    for v, request, params in requests(vectors):
        assert signature.canonical(request, params) == v["canonical"], v["description"]


def test_signed_data(vectors: dict[str, Any]) -> None:
    for v in vectors["requests"]:
        assert signature.signed_data(v["canonical"].encode()).hex() == v["signed_data_hex"], v["description"]


def test_signatures(vectors: dict[str, Any], vector_key: Ed25519Key) -> None:
    for v in vectors["requests"]:
        blob = signature.sshsig(vector_key, v["canonical"].encode())
        assert base64.b64encode(blob).decode() == v["signature"], v["description"]


def test_authorization_headers(vectors: dict[str, Any], vector_key: Ed25519Key) -> None:
    for v, request, params in requests(vectors):
        header = signature.sign_request(vector_key, request, params.timestamp, params.nonce)
        assert header == v["authorization"], v["description"]
