"""Client checks that need no server."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

import pytest

import rvault
from rvault import paths

if TYPE_CHECKING:
    from pathlib import Path

    from rvault.keys import Ed25519Key


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost:12345",
        "http://127.0.0.1:12345/",
        "http://[::1]:8080",
        "https://vault.example",
        "https://vault.example:8443",
    ],
)
def test_accepted_urls(vector_key: Ed25519Key, url: str) -> None:
    assert rvault.Client(url, signer=vector_key).url.path == ""


@pytest.mark.parametrize(
    "url",
    [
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
    ],
)
def test_refused_urls(vector_key: Ed25519Key, url: str) -> None:
    with pytest.raises(rvault.ConfigError):
        rvault.Client(url, signer=vector_key)


def test_credential_repr_hides_the_secret() -> None:
    now = datetime.now(UTC)
    credential = rvault.Credential(1, "db", "", "txt", "s3cr3t", now, now)
    assert "s3cr3t" not in repr(credential)
    assert "s3cr3t" not in str(credential)
    assert credential.content == "s3cr3t"


def test_client_repr_shows_the_key_fingerprint(vector_key: Ed25519Key) -> None:
    assert "SHA256:" in repr(rvault.Client("http://localhost", signer=vector_key))


def test_requires_a_key(tmp_path: Path) -> None:
    with pytest.raises(rvault.KeyLoadError):
        rvault.client(env={"XDG_CONFIG_HOME": str(tmp_path)})


@pytest.mark.parametrize(("method", "path"), [("GET", "credentials"), ("GET", "/a b"), ("PATCH", "/credentials/1")])
def test_rejects_invalid_requests(vector_key: Ed25519Key, method: str, path: str) -> None:
    with pytest.raises(ValueError, match=r"invalid request path|unsupported method"):
        rvault.Client("http://localhost", signer=vector_key).request(method, path)


def test_ids_must_be_integers() -> None:
    with pytest.raises(TypeError):
        paths.by_id("1")  # type: ignore[arg-type]
