"""Runs the client against a real rvaultd, built from this repository with go.

Skipped without go, or with RVAULT_SKIP_INTEGRATION=1.
"""

from __future__ import annotations

import contextlib
import http.client
import os
import secrets
import socket
import subprocess
import time
import urllib.parse
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING

import pytest
from conftest import require

import rvault
from rvault.keys import Ed25519Key

if TYPE_CHECKING:
    from collections.abc import Iterator

PASSPHRASE = "integration test passphrase"
ADMIN_PASSWORD = "integration admin password"
REPO = Path(__file__).resolve().parents[3]


def free_port() -> int:
    """Return a free TCP port on 127.0.0.1."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port: int = s.getsockname()[1]
        return port


class Server:
    """A running rvaultd, with an admin session to register keys."""

    def __init__(self, tmp: Path) -> None:
        """Build and start rvaultd in tmp, then sign in to its admin interface."""
        self.api, self.admin = free_port(), free_port()
        self.url = f"http://127.0.0.1:{self.api}"
        self._cookie = ""
        binary = tmp / "rvaultd"
        subprocess.run(["go", "build", "-o", str(binary), "./cmd/rvaultd"], cwd=REPO, check=True)
        self._log = (tmp / "log").open("w")
        self.proc = subprocess.Popen(
            [
                str(binary),
                "-db",
                str(tmp / "test.db"),
                "-addr",
                f"127.0.0.1:{self.api}",
                "-admin-addr",
                f"127.0.0.1:{self.admin}",
            ],
            env={**os.environ, "RVAULT_PASSPHRASE": PASSPHRASE},
            stdout=self._log,
            stderr=subprocess.STDOUT,
        )
        self._wait()
        self._post("/admin/login", {"login": "admin", "password": PASSPHRASE})
        status = self._post(
            "/admin/account",
            {
                "login": "admin",
                "current_password": PASSPHRASE,
                "new_password": ADMIN_PASSWORD,
                "confirm_password": ADMIN_PASSWORD,
            },
        )
        assert status == 303, "admin sign-in failed"

    def register(self, public_key: str, permission: str) -> None:
        """Register a public key line on the admin "API keys" page."""
        status = self._post(
            "/admin/keys", {"name": f"k{secrets.token_hex(4)}", "public_key": public_key, "permission": permission}
        )
        assert status == 303, "key registration failed"

    def stop(self) -> None:
        """Stop the server."""
        self.proc.terminate()
        self.proc.wait()
        self._log.close()

    def _wait(self) -> None:
        for _ in range(100):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", self.admin), timeout=1):
                return
            time.sleep(0.1)
        pytest.fail("rvaultd did not start")

    def _post(self, path: str, form: dict[str, str]) -> int:
        conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=30)
        try:
            headers = {"Content-Type": "application/x-www-form-urlencoded"}
            if self._cookie:
                headers["Cookie"] = self._cookie
            conn.request("POST", path, urllib.parse.urlencode(form), headers)
            res = conn.getresponse()
            res.read()
            for value in res.headers.get_all("Set-Cookie") or []:
                if value.startswith("rvault_admin="):
                    self._cookie = value.split(";", 1)[0]
            return res.status
        finally:
            conn.close()


@pytest.fixture(scope="module")
def server(tmp_path_factory: pytest.TempPathFactory) -> Iterator[Server]:
    """One rvaultd for the tests of this module."""
    require("go")
    if os.environ.get("RVAULT_SKIP_INTEGRATION"):
        pytest.skip("RVAULT_SKIP_INTEGRATION is set")
    srv = Server(tmp_path_factory.mktemp("rvaultd"))
    yield srv
    srv.stop()


def new_client(server: Server, permission: str) -> rvault.Client:
    """Return a client with a new key registered with permission."""
    key = Ed25519Key.from_seed(secrets.token_bytes(32))
    server.register(str(key.public_key), permission)
    return rvault.Client(server.url, signer=key)


@pytest.fixture(scope="module")
def writer(server: Server) -> rvault.Client:
    """Return a client with a read-write key."""
    return new_client(server, "read-write")


def unique(name: str) -> str:
    """Return a unique credential name."""
    return f"{name}-{secrets.token_hex(4)}"


def test_create_deduces_the_format_from_the_filename(writer: rvault.Client) -> None:
    created = writer.create(unique("json"), '{"u":"bob"}', filename="/tmp/db.json")  # noqa: S108
    assert (created.format, created.content) == ("json", '{"u":"bob"}')


def test_list_omits_the_content(writer: rvault.Client) -> None:
    created = writer.create(unique("listed"), "secret")
    listed = next(c for c in writer.list() if c.id == created.id)
    assert (listed.name, listed.content) == (created.name, None)


def test_get_by_name_and_raw_by_id(writer: rvault.Client) -> None:
    created = writer.create(unique("db"), "é secret", description="main")
    got = writer.get(created.name)
    assert (got.description, got.content) == ("main", "é secret")
    assert isinstance(got.created_at, datetime)
    assert writer.raw(created.id) == "é secret"


def test_update_replaces_every_field(writer: rvault.Client) -> None:
    created = writer.create(unique("upd"), "old", description="old")
    updated = writer.update(created.id, created.name, "new", format="txt")
    assert (updated.content, updated.description) == ("new", "")


def test_delete(writer: rvault.Client) -> None:
    created = writer.create(unique("del"), "x")
    writer.delete(created.id)
    with pytest.raises(rvault.NotFoundError):
        writer.get(created.name)


@pytest.mark.parametrize(
    "name", [".", "..", "...", "a b", "é ✓", "a+b", "100%", "a?b#c", "+5", "-1", "~x", "a&b=c;d", '"q"', "a\\b"]
)
def test_names_that_need_escaping(writer: rvault.Client, name: str) -> None:
    created = writer.create(name, f"v-{name}")
    try:
        assert writer.raw(name) == f"v-{name}"
    finally:
        writer.delete(created.id)


def test_read_only_key(server: Server) -> None:
    reader = new_client(server, "read")
    assert isinstance(reader.list(), list)
    with pytest.raises(rvault.ForbiddenError):
        reader.create(unique("x"), "y")


def test_unknown_key(server: Server) -> None:
    stranger = rvault.Client(server.url, signer=Ed25519Key.from_seed(secrets.token_bytes(32)))
    with pytest.raises(rvault.UnauthorizedError) as error:
        stranger.list()
    assert error.value.status == 401


def test_validation_error(writer: rvault.Client) -> None:
    with pytest.raises(rvault.APIError, match="invalid JSON") as error:
        writer.create(unique("bad"), "{", format="json")
    assert error.value.status == 400


def test_from_config_with_a_key_file(server: Server, tmp_path: Path) -> None:
    require("ssh-keygen")
    key = tmp_path / "id"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    server.register(Path(f"{key}.pub").read_text(), "read")
    env = {"XDG_CONFIG_HOME": str(tmp_path), "RVAULT_URL": server.url, "RVAULT_KEY": str(key)}
    assert isinstance(rvault.client(env=env).list(), list)
