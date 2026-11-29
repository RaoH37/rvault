"""Sends signed requests (spec/PROTOCOL.md, sections 2 and 3)."""

from __future__ import annotations

import http.client
import ipaddress
import json
import ssl
from typing import TYPE_CHECKING
from urllib.parse import SplitResult, urlsplit

from rvault import signature
from rvault.errors import APIError, ConfigError, RvaultError

if TYPE_CHECKING:
    from rvault.signer import Signer

MAX_RESPONSE = 8 * 1024 * 1024
"""Bound on responses: the largest credential plus JSON overhead."""

METHODS = frozenset({"GET", "POST", "PUT", "DELETE"})


def parse_url(url: str) -> SplitResult:
    """Validate a server URL: scheme://host[:port], plain http only to loopback."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError as e:
        msg = f"invalid server URL {url!r}: {e}"
        raise ConfigError(msg) from e
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        msg = f"invalid server URL {url!r}: expected http(s)://host[:port]"
        raise ConfigError(msg)
    if parts.username is not None or parts.query or parts.fragment or parts.path not in {"", "/"}:
        msg = f"invalid server URL {url!r}: expected scheme://host[:port], without path"
        raise ConfigError(msg)
    if parts.scheme == "http" and not _loopback(parts.hostname):
        msg = f"refusing plain HTTP to {parts.hostname}: secrets would travel in clear text, use https"
        raise ConfigError(msg)
    del port  # validated above
    return parts._replace(path="")


def _loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Transport:
    """Opens a new connection for each request: a transport can be shared between threads.

    No HTTP proxy is used, certificates are verified, redirects are not followed.
    """

    def __init__(self, url: SplitResult, signer: Signer, timeout: float, ca_file: str | None = None) -> None:
        """Send requests to url, signed by signer."""
        self._url = url
        self._signer = signer
        self._timeout = timeout
        self._context = _tls_context(ca_file) if url.scheme == "https" else None

    def request(self, method: str, path: str, body: bytes | None = None) -> bytes:
        """Send a signed request and return the body of a 2xx response.

        path is the escaped request URI. Raises APIError for other responses.
        """
        method = method.upper()
        if method not in METHODS:
            msg = f"unsupported method {method}"
            raise ValueError(msg)
        if not path.startswith("/") or any(c in path for c in " #\r\n\t"):
            msg = f"invalid request path {path!r}"
            raise ValueError(msg)
        conn = self._connection()
        try:
            conn.request(method, path, body=body, headers=self._headers(method, path, body or b""))
            response = conn.getresponse()
            data = response.read(MAX_RESPONSE + 1)
        except (OSError, http.client.HTTPException) as e:
            msg = f"{method} {self._url.geturl()}{path}: {e}"
            raise RvaultError(msg) from e
        finally:
            conn.close()
        if len(data) > MAX_RESPONSE:
            msg = "response too large"
            raise RvaultError(msg)
        if not 200 <= response.status < 300:  # noqa: PLR2004
            raise APIError.for_status(response.status, _error_message(data))
        return data

    def _headers(self, method: str, path: str, body: bytes) -> dict[str, str]:
        from rvault import __version__  # noqa: PLC0415 (circular import)

        host = self._host_header()
        request = signature.Request(method=method, request_uri=path, host=host, body=body)
        headers = {
            "Host": host,
            "User-Agent": f"rvault-python/{__version__}",
            "Content-Digest": signature.digest(body),
            "Authorization": signature.sign_request(self._signer, request),
        }
        if body:
            headers["Content-Type"] = "application/json"
        return headers

    def _host_header(self) -> str:
        host = self._url.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        default = 443 if self._url.scheme == "https" else 80
        port = self._url.port
        return host if port in {None, default} else f"{host}:{port}"

    def _connection(self) -> http.client.HTTPConnection:
        host, port = self._url.hostname or "", self._url.port
        if self._context is not None:
            return http.client.HTTPSConnection(host, port, timeout=self._timeout, context=self._context)
        return http.client.HTTPConnection(host, port, timeout=self._timeout)


def _tls_context(ca_file: str | None) -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    if ca_file:
        try:
            context.load_verify_locations(cafile=ca_file)
        except (OSError, ssl.SSLError) as e:
            msg = f"CA file {ca_file}: {e}"
            raise ConfigError(msg) from e
    return context


def _error_message(data: bytes) -> str | None:
    try:
        message = json.loads(data)
    except ValueError:
        return data.decode(errors="replace").strip()[:200] or None
    return str(message["error"]) if isinstance(message, dict) and "error" in message else None
