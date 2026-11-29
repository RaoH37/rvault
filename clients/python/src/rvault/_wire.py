"""SSH wire encoding (RFC 4251): uint32 big-endian and length-prefixed strings."""

from __future__ import annotations

import struct


def string(data: bytes | str) -> bytes:
    """Return data as a length-prefixed SSH string."""
    raw = data.encode() if isinstance(data, str) else data
    return struct.pack(">I", len(raw)) + raw


def uint32(value: int) -> bytes:
    """Return value as a big-endian uint32."""
    return struct.pack(">I", value)


class Reader:
    """Reads SSH wire data; raises ValueError when it is truncated."""

    def __init__(self, data: bytes) -> None:
        """Read data from the start."""
        self._data = data
        self._pos = 0

    def read(self, count: int) -> bytes:
        """Return the next count bytes."""
        if count > len(self._data) - self._pos:
            msg = "truncated SSH data"
            raise ValueError(msg)
        chunk = self._data[self._pos : self._pos + count]
        self._pos += count
        return chunk

    def byte(self) -> int:
        """Return the next byte."""
        return self.read(1)[0]

    def uint32(self) -> int:
        """Return the next uint32."""
        value: int = struct.unpack(">I", self.read(4))[0]
        return value

    def string(self) -> bytes:
        """Return the next length-prefixed string."""
        return self.read(self.uint32())
