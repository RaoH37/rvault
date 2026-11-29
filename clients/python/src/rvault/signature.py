"""The request signature of spec/PROTOCOL.md (rvault-sig-v1)."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from rvault import _wire

if TYPE_CHECKING:
    from rvault.signer import Signer

VERSION = "rvault-sig-v1"
NAMESPACE = "rvault-api"
HASH_ALGORITHM = "sha512"
MAGIC = b"SSHSIG"

_BRACKETED_WITH_PORT = re.compile(r"\[([^\]]*)\]:[^:]*")
_HOST_WITH_PORT = re.compile(r"([^:\[\]]*):[^:]*")


@dataclass(frozen=True)
class Request:
    """What is signed of an HTTP request: request_uri is the path and query exactly as sent."""

    method: str
    request_uri: str
    host: str
    body: bytes = b""


@dataclass(frozen=True)
class Params:
    """The parameters of the Authorization header, besides the signature."""

    key_id: str
    timestamp: int
    nonce: str


def digest(body: bytes) -> str:
    """Return the body digest: "sha-256=:<base64>:"."""
    return "sha-256=:" + base64.b64encode(hashlib.sha256(body).digest()).decode() + ":"


def normalize_host(host: str) -> str:
    """Lower-case a Host header value and strip its port, IPv6 brackets and trailing dot."""
    m = _BRACKETED_WITH_PORT.fullmatch(host) or _HOST_WITH_PORT.fullmatch(host)
    if m:
        host = m.group(1)
    return host.lstrip("[").rstrip("]").removesuffix(".").lower()


def canonical(request: Request, params: Params) -> str:
    """Return the string to sign."""
    return "\n".join(
        [
            VERSION,
            request.method.upper(),
            request.request_uri,
            normalize_host(request.host),
            str(params.timestamp),
            params.nonce,
            params.key_id,
            digest(request.body),
        ]
    )


def signed_data(message: bytes) -> bytes:
    """Return what the key signs: the SSHSIG pre-image of message."""
    return (
        MAGIC
        + _wire.string(NAMESPACE)
        + _wire.string(b"")
        + _wire.string(HASH_ALGORITHM)
        + _wire.string(hashlib.sha512(message).digest())
    )


def sshsig(signer: Signer, message: bytes) -> bytes:
    """Return the binary SSHSIG blob of message signed by signer."""
    return (
        MAGIC
        + _wire.uint32(1)
        + _wire.string(signer.public_key.blob)
        + _wire.string(NAMESPACE)
        + _wire.string(b"")
        + _wire.string(HASH_ALGORITHM)
        + _wire.string(signer.sign(signed_data(message)))
    )


def authorization(params: Params, signature: bytes) -> str:
    """Return the Authorization header value."""
    sig = base64.b64encode(signature).decode()
    return f'Signature keyid="{params.key_id}", ts="{params.timestamp}", nonce="{params.nonce}", sig="{sig}"'


def new_nonce() -> str:
    """Return a random nonce (24 characters, base64url)."""
    return secrets.token_urlsafe(18)


def sign_request(signer: Signer, request: Request, timestamp: int | None = None, nonce: str | None = None) -> str:
    """Sign request with signer (a key file or ssh-agent) and return the Authorization header value."""
    params = Params(
        key_id=signer.public_key.fingerprint,
        timestamp=int(time.time()) if timestamp is None else timestamp,
        nonce=new_nonce() if nonce is None else nonce,
    )
    return authorization(params, sshsig(signer, canonical(request, params).encode()))
