"""A minimal ssh-agent client (draft-miller-ssh-agent): lists keys and signs."""

from __future__ import annotations

import socket

from rvault import _wire
from rvault.errors import AgentError
from rvault.keys import ALLOWED_TYPES, PublicKey

FAILURE = 5
REQUEST_IDENTITIES = 11
IDENTITIES_ANSWER = 12
SIGN_REQUEST = 13
SIGN_RESPONSE = 14
MAX_MESSAGE = 256 * 1024
TIMEOUT = 30.0


class Agent:
    """Client of the ssh-agent listening on socket_path.

    Each call opens its own connection, so an Agent can be shared between
    threads.
    """

    def __init__(self, socket_path: str) -> None:
        """Talk to the agent at socket_path."""
        self.socket_path = socket_path

    def keys(self) -> list[PublicKey]:
        """Return the keys of the agent whose type is supported."""
        try:
            reader = _wire.Reader(self._call(bytes([REQUEST_IDENTITIES]), IDENTITIES_ANSWER))
            keys = []
            for _ in range(reader.uint32()):
                blob, comment = reader.string(), reader.string()
                key_type = _wire.Reader(blob).string().decode(errors="replace")
                if key_type in ALLOWED_TYPES:
                    keys.append(PublicKey(key_type, blob, comment.decode(errors="replace")))
        except ValueError as e:
            msg = "malformed ssh-agent answer"
            raise AgentError(msg) from e
        return keys

    def sign(self, key: PublicKey, data: bytes) -> bytes:
        """Return the SSH signature of data by key (the private key never leaves the agent)."""
        request = bytes([SIGN_REQUEST]) + _wire.string(key.blob) + _wire.string(data) + _wire.uint32(0)
        try:
            return _wire.Reader(self._call(request, SIGN_RESPONSE)).string()
        except ValueError as e:
            msg = "malformed ssh-agent answer"
            raise AgentError(msg) from e

    def _call(self, request: bytes, expected: int) -> bytes:
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(TIMEOUT)
                sock.connect(self.socket_path)
                sock.sendall(_wire.string(request))
                answer = _read_message(sock)
        except OSError as e:
            msg = f"ssh-agent ({self.socket_path}): {e}"
            raise AgentError(msg) from e
        if answer[0] == FAILURE:
            msg = "ssh-agent refused the request"
            raise AgentError(msg)
        if answer[0] != expected:
            msg = f"unexpected ssh-agent answer {answer[0]}"
            raise AgentError(msg)
        return answer[1:]


def _read_message(sock: socket.socket) -> bytes:
    length = int.from_bytes(_read(sock, 4), "big")
    if length == 0 or length > MAX_MESSAGE:
        msg = "ssh-agent answer too large"
        raise AgentError(msg)
    return _read(sock, length)


def _read(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            msg = "ssh-agent closed the connection"
            raise AgentError(msg)
        data += chunk
    return data
