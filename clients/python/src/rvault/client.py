"""Client of the rvault API."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rvault import config as _config
from rvault import paths
from rvault._transport import Transport, parse_url
from rvault.credential import Credential
from rvault.signer import Signer, load_signer

if TYPE_CHECKING:
    from collections.abc import Mapping

    from rvault.keys import PromptFunc

DEFAULT_TIMEOUT = 30.0


class Client:
    """Client of the rvault API: every request is signed with an SSH key (spec/PROTOCOL.md).

    A client holds no connection: it can be shared between threads.

        client = rvault.client()           # RVAULT_URL, RVAULT_KEY...
        client.raw("my-service")           # the secret
    """

    def __init__(  # noqa: PLR0913
        self,
        url: str = _config.DEFAULT_URL,
        key: str | Path | None = None,
        *,
        ca_file: str | Path | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        signer: Signer | None = None,
        prompt: PromptFunc | None = None,
    ) -> None:
        """Create a client.

        url is scheme://host[:port], plain http only to loopback. key is the
        private key file ("~/" expanded); with ssh-agent, its .pub selects the
        agent key. ca_file adds trusted CA certificates (PEM). signer replaces
        key and ssh-agent. prompt returns the passphrase of an encrypted key
        file (needs rvault[encrypted-keys]).
        """
        self.url = parse_url(url)
        self._signer = signer or load_signer(_config.expand_home(str(key) if key else None), prompt=prompt)
        ca = _config.expand_home(str(ca_file) if ca_file else None)
        self._transport = Transport(self.url, self._signer, timeout, ca)

    @classmethod
    def from_config(
        cls,
        path: str | Path | None = None,
        env: Mapping[str, str] | None = None,
        **options: Any,  # noqa: ANN401 (the options of __init__)
    ) -> Client:
        """Create a client with the configuration of the rvault command, overridden by options.

        The configuration comes from env (default os.environ) and the file
        path (default ~/.config/rvault/client.toml); the ssh-agent socket is
        env["SSH_AUTH_SOCK"].
        """
        env = os.environ if env is None else env
        cfg = _config.load(path, env)
        if "signer" not in options:
            explicit_key = options.pop("key", None)
            key = _config.expand_home(str(explicit_key)) if explicit_key else cfg.key
            options["signer"] = load_signer(
                key, agent_socket=env.get("SSH_AUTH_SOCK", ""), prompt=options.pop("prompt", None)
            )
        options.setdefault("ca_file", cfg.ca)
        return cls(options.pop("url", cfg.url), **options)

    def list(self) -> list[Credential]:
        """Return all credentials, without their content."""
        return [Credential.from_api(c) for c in self._json("GET", "/credentials")]

    def get(self, ref: str | int) -> Credential:
        """Return the credential designated by ref (id or name), with its content."""
        return Credential.from_api(self._json("GET", paths.credential(ref)))

    def raw(self, ref: str | int) -> str:
        """Return the secret alone of the credential designated by ref (id or name)."""
        return self.request("GET", paths.credential(ref, "/raw")).decode()

    def create(
        self,
        name: str,
        content: str,
        *,
        description: str = "",
        format: str = "",  # noqa: A002 (the field of the API)
        filename: str | Path | None = None,
    ) -> Credential:
        """Create a credential.

        Without format, the server deduces it from the extension of filename
        (the file content was read from), else uses txt.
        """
        body: dict[str, str] = {"name": name, "description": description, "format": format, "credentials": content}
        if filename:
            body["filename"] = Path(filename).name
        return Credential.from_api(self._json("POST", "/credentials", body))

    def update(
        self,
        credential_id: int,
        name: str,
        content: str,
        *,
        description: str = "",
        format: str = "",  # noqa: A002 (the field of the API)
    ) -> Credential:
        """Replace every field of the credential credential_id."""
        body = {"name": name, "description": description, "format": format, "credentials": content}
        return Credential.from_api(self._json("PUT", paths.by_id(credential_id), body))

    def delete(self, credential_id: int) -> None:
        """Delete the credential credential_id."""
        self.request("DELETE", paths.by_id(credential_id))

    def request(self, method: str, path: str, body: bytes | None = None) -> bytes:
        """Send a signed request; path is the escaped request URI, e.g. "/by-name/my%20db".

        Return the body of a 2xx response; raise APIError for other responses.
        """
        return self._transport.request(method, path, body)

    def _json(self, method: str, path: str, body: dict[str, str] | None = None) -> Any:  # noqa: ANN401 (JSON)
        payload = json.dumps(body).encode() if body is not None else None
        return json.loads(self.request(method, path, payload))

    def __repr__(self) -> str:
        """Show the URL and the key fingerprint."""
        return f"<rvault.Client {self.url.geturl()} key={self._signer.public_key.fingerprint}>"
