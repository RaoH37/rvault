"""Errors raised by the library: all inherit from RvaultError."""

from __future__ import annotations

UNAUTHORIZED_HINT = "authentication failed (is the key registered, not revoked nor expired, and the clock on time?)"


class RvaultError(Exception):
    """Base class of the errors of this library; also network and TLS errors."""


class ConfigError(RvaultError):
    """Invalid client configuration (URL, configuration file...)."""


class KeyLoadError(RvaultError):
    """The signing key cannot be loaded."""


class AgentError(RvaultError):
    """ssh-agent failed or refused to sign."""


class APIError(RvaultError):
    """A non-2xx response of the server."""

    def __init__(self, status: int, message: str | None = None) -> None:
        """Build the error of an HTTP status and the server's message."""
        self.status = status
        text = message or f"HTTP {status}"
        if status == 401:  # noqa: PLR2004
            text = UNAUTHORIZED_HINT
        super().__init__(f"{status}: {text}")

    @staticmethod
    def for_status(status: int, message: str | None) -> APIError:
        """Return the error matching an HTTP status."""
        cls = {401: UnauthorizedError, 403: ForbiddenError, 404: NotFoundError}.get(status, APIError)
        return cls(status, message)


class NotFoundError(APIError):
    """404: no credential with this id or name."""


class UnauthorizedError(APIError):
    """401: the signature was refused (the server logs the reason)."""


class ForbiddenError(APIError):
    """403: the key is read-only (or the Host header was refused)."""
