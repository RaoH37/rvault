"""Key files written by ssh-keygen."""

from __future__ import annotations

import base64
import subprocess
from typing import TYPE_CHECKING

import pytest
from conftest import require

from rvault import signature
from rvault.errors import KeyLoadError
from rvault.keys import Ed25519Key, PublicKey

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def keygen(tmp_path: Path, name: str, key_type: str = "ed25519", passphrase: str = "") -> Path:
    """Create a key with ssh-keygen."""
    require("ssh-keygen")
    path = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", key_type, "-N", passphrase, "-C", "test", "-f", str(path)], check=True)
    return path


def test_reads_an_ssh_keygen_key(tmp_path: Path) -> None:
    path = keygen(tmp_path, "id")
    key = Ed25519Key.read(path)
    assert key.public_key == PublicKey.read(f"{path}.pub")
    assert key.public_key.comment == "test"
    fingerprint = subprocess.run(
        ["ssh-keygen", "-l", "-f", f"{path}.pub"], check=True, capture_output=True, text=True
    ).stdout.split()[1]
    assert key.public_key.fingerprint == fingerprint
    assert "PRIVATE" not in repr(key)


def test_signature_verifies_with_ssh_keygen(tmp_path: Path) -> None:
    path = keygen(tmp_path, "id")
    message = b"rvault-sig-v1\nGET\n/credentials"
    blob = signature.sshsig(Ed25519Key.read(path), message)
    sig = tmp_path / "sig"
    sig.write_bytes(b"-----BEGIN SSH SIGNATURE-----\n" + base64.encodebytes(blob) + b"-----END SSH SIGNATURE-----\n")
    signers = tmp_path / "signers"
    signers.write_text("test " + (tmp_path / "id.pub").read_text())
    subprocess.run(
        ["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", "test", "-n", "rvault-api", "-s", str(sig)],
        input=message,
        check=True,
        capture_output=True,
    )


def test_encrypted_key_without_prompt_must_be_in_the_agent(tmp_path: Path) -> None:
    path = keygen(tmp_path, "enc", passphrase="a passphrase")
    with pytest.raises(KeyLoadError, match="encrypted: load it in ssh-agent"):
        Ed25519Key.read(path)


def test_encrypted_key_with_prompt(tmp_path: Path) -> None:
    pytest.importorskip("bcrypt")
    path = keygen(tmp_path, "enc", passphrase="a passphrase")
    asked: list[str] = []

    def prompt(p: str) -> str:
        asked.append(p)
        return "a passphrase"

    key = Ed25519Key.read(path, prompt)
    assert key.public_key == PublicKey.read(f"{path}.pub")
    assert asked == [str(path)]
    with pytest.raises(KeyLoadError, match="wrong passphrase"):
        Ed25519Key.read(path, lambda _: b"wrong")


def test_unsupported_key_types(tmp_path: Path) -> None:
    path = keygen(tmp_path, "ecdsa", "ecdsa")
    with pytest.raises(KeyLoadError):
        Ed25519Key.read(path)
    with pytest.raises(KeyLoadError):
        PublicKey.read(f"{path}.pub")


@pytest.mark.parametrize(
    "call",
    [
        lambda _: PublicKey.parse("ssh-ed25519 not-base64"),
        lambda _: PublicKey.parse("ssh-ed25519"),
        lambda _: Ed25519Key.parse("garbage"),
        lambda tmp: Ed25519Key.read(tmp / "missing"),
        lambda tmp: PublicKey.read(tmp / "missing.pub"),
    ],
)
def test_malformed_or_missing_keys(tmp_path: Path, call: Callable[[Path], object]) -> None:
    with pytest.raises(KeyLoadError):
        call(tmp_path)
