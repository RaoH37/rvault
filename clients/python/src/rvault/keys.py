"""OpenSSH public keys and Ed25519 private keys."""

from __future__ import annotations

import base64
import binascii
import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import TypeAlias

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from rvault import _wire
from rvault.errors import KeyLoadError

ALLOWED_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com")
"""Key types accepted by the server."""

PromptFunc: TypeAlias = Callable[[str], bytes | str]
"""Asks for the passphrase of the key file whose path it is given."""


@dataclass(frozen=True)
class PublicKey:
    """An OpenSSH public key. Keys are equal when their blobs are."""

    type: str
    blob: bytes
    comment: str = field(default="", compare=False)

    @classmethod
    def parse(cls, line: str) -> PublicKey:
        """Parse an authorized_keys line: "ssh-ed25519 AAAA... comment"."""
        parts = line.strip().split(maxsplit=2)
        if len(parts) < 2:  # noqa: PLR2004
            msg = "not an OpenSSH public key"
            raise KeyLoadError(msg)
        key_type, data = parts[0], parts[1]
        try:
            blob = base64.b64decode(data, validate=True)
            embedded = _wire.Reader(blob).string()
        except (binascii.Error, ValueError) as e:
            msg = "malformed public key"
            raise KeyLoadError(msg) from e
        if embedded != key_type.encode():
            msg = "malformed public key"
            raise KeyLoadError(msg)
        if key_type not in ALLOWED_TYPES:
            msg = f"key type {key_type} is not supported (use {' or '.join(ALLOWED_TYPES)})"
            raise KeyLoadError(msg)
        return cls(key_type, blob, parts[2] if len(parts) > 2 else "")  # noqa: PLR2004

    @classmethod
    def read(cls, path: str | Path) -> PublicKey:
        """Read a .pub file."""
        try:
            return cls.parse(Path(path).read_text())
        except OSError as e:
            msg = f"read public key: {e}"
            raise KeyLoadError(msg) from e

    @property
    def fingerprint(self) -> str:
        """Return the fingerprint as printed by ssh-keygen -l: "SHA256:..."."""
        digest = hashlib.sha256(self.blob).digest()
        return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")

    def __str__(self) -> str:
        """Return the authorized_keys line, without comment."""
        return f"{self.type} {base64.b64encode(self.blob).decode()}"


class Ed25519Key:
    """An Ed25519 private key, which signs locally."""

    def __init__(self, key: Ed25519PrivateKey, comment: str = "") -> None:
        """Wrap a cryptography private key."""
        self._key = key
        raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.public_key = PublicKey("ssh-ed25519", _wire.string("ssh-ed25519") + _wire.string(raw), comment)

    @classmethod
    def from_seed(cls, seed: bytes, comment: str = "") -> Ed25519Key:
        """Build a key from its 32-byte seed."""
        return cls(Ed25519PrivateKey.from_private_bytes(seed), comment)

    @classmethod
    def read(cls, path: str | Path, prompt: PromptFunc | None = None) -> Ed25519Key:
        """Read an OpenSSH private key file; see parse."""
        try:
            data = Path(path).read_bytes()
        except OSError as e:
            msg = f"read private key: {e}"
            raise KeyLoadError(msg) from e
        return cls.parse(data, str(path), prompt)

    @classmethod
    def parse(
        cls,
        pem: bytes | str,
        path: str = "the key",
        prompt: PromptFunc | None = None,
    ) -> Ed25519Key:
        """Parse an OpenSSH private key.

        A passphrase-protected key is decrypted with the passphrase returned
        by prompt(path), which needs the bcrypt package (rvault[encrypted-keys]).
        Without prompt, such keys and FIDO keys must be loaded in ssh-agent.
        """
        data = pem.encode() if isinstance(pem, str) else pem
        if b"-----BEGIN OPENSSH PRIVATE KEY-----" not in data:
            msg = f"{path}: not an OpenSSH private key (expected -----BEGIN OPENSSH PRIVATE KEY-----)"
            raise KeyLoadError(msg)
        key = _load(data, path, prompt)
        if not isinstance(key, Ed25519PrivateKey):
            msg = f"{path}: key type is not supported (use ssh-ed25519; FIDO keys must be loaded in ssh-agent)"
            raise KeyLoadError(msg)
        return cls(key, _comment(data))

    def sign(self, data: bytes) -> bytes:
        """Return the SSH signature of data: string "ssh-ed25519" + string(signature)."""
        return _wire.string("ssh-ed25519") + _wire.string(self._key.sign(data))

    def __repr__(self) -> str:
        """Show the fingerprint, never the key."""
        return f"<Ed25519Key {self.public_key.fingerprint}>"


def _load(data: bytes, path: str, prompt: PromptFunc | None) -> object:
    try:
        return serialization.load_ssh_private_key(data, password=None)
    except TypeError as e:  # password-protected
        if prompt is None:
            msg = f"{path} is encrypted: load it in ssh-agent (ssh-add {path})"
            raise KeyLoadError(msg) from e
    except UnsupportedAlgorithm as e:
        msg = f"{path}: unsupported key ({e}); FIDO keys must be loaded in ssh-agent"
        raise KeyLoadError(msg) from e
    except ValueError as e:
        msg = f"{path}: malformed OpenSSH private key ({e})"
        raise KeyLoadError(msg) from e
    passphrase = prompt(path)
    try:
        return serialization.load_ssh_private_key(
            data, password=passphrase.encode() if isinstance(passphrase, str) else passphrase
        )
    except UnsupportedAlgorithm as e:
        msg = f"{path} is encrypted and bcrypt is not installed: pip install 'rvault[encrypted-keys]', or use ssh-agent"
        raise KeyLoadError(msg) from e
    except ValueError as e:
        msg = f"{path}: wrong passphrase or malformed key"
        raise KeyLoadError(msg) from e


def _comment(data: bytes) -> str:
    """Return the comment of an unencrypted OpenSSH private key, else ""."""
    try:
        body = data.split(b"-----BEGIN OPENSSH PRIVATE KEY-----", 1)[1].split(b"-----END", 1)[0]
        reader = _wire.Reader(base64.b64decode(b"".join(body.split())))
        reader.read(len(b"openssh-key-v1\0"))
        if reader.string() != b"none":
            return ""
        reader.string()  # KDF name
        reader.string()  # KDF options
        reader.uint32()  # number of keys
        reader.string()  # public key
        private = _wire.Reader(reader.string())
        private.read(8)  # check integers
        private.string()  # key type
        private.string()  # public key
        private.string()  # private key
        return private.string().decode(errors="replace")
    except (ValueError, IndexError, binascii.Error):
        return ""
