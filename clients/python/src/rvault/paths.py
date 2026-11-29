"""API paths of credentials (spec/PROTOCOL.md, section 5)."""

from __future__ import annotations

_UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def credential(ref: str | int, suffix: str = "") -> str:
    """Return the request path of a credential designated by its id (all ASCII digits) or its name.

    suffix is "" or "/raw".
    """
    ref = str(ref)
    if ref.isascii() and ref.isdigit():
        return f"/credentials/{ref}{suffix}"
    return f"/by-name/{escape_name(ref)}{suffix}"


def by_id(credential_id: int) -> str:
    """Return the path of the credential id, for updates and deletions."""
    if isinstance(credential_id, bool) or not isinstance(credential_id, int):
        msg = f"credential id must be an int, not {type(credential_id).__name__}"
        raise TypeError(msg)
    return f"/credentials/{credential_id}"


def escape_name(name: str) -> str:
    """Percent-encode every UTF-8 byte but the unreserved characters (A-Z a-z 0-9 - . _ ~).

    "." and ".." are encoded entirely, since they would be read as path segments.
    """
    if name in {".", ".."}:
        return name.replace(".", "%2E")
    return "".join(chr(b) if b in _UNRESERVED else f"%{b:02X}" for b in name.encode())
