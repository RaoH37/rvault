"""Choice of the key that signs API requests (spec/PROTOCOL.md, section 6)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

from rvault.agent import Agent
from rvault.errors import AgentError, KeyLoadError
from rvault.keys import Ed25519Key, PromptFunc, PublicKey


class Signer(Protocol):
    """Signs data with an SSH key: a key file or ssh-agent."""

    @property
    def public_key(self) -> PublicKey:
        """The public key."""
        ...

    def sign(self, data: bytes) -> bytes:
        """Return the SSH signature of data."""
        ...


class AgentSigner:
    """Signs with a key held by ssh-agent."""

    def __init__(self, agent: Agent, public_key: PublicKey) -> None:
        """Sign with public_key's private key, in agent."""
        self._agent = agent
        self._public_key = public_key

    @property
    def public_key(self) -> PublicKey:
        """The public key."""
        return self._public_key

    def sign(self, data: bytes) -> bytes:
        """Return the SSH signature of data."""
        return self._agent.sign(self._public_key, data)

    def __repr__(self) -> str:
        """Show the fingerprint."""
        return f"<AgentSigner {self._public_key.fingerprint} via ssh-agent>"


def load_signer(
    key_path: str | Path | None,
    agent_socket: str | None = None,
    prompt: PromptFunc | None = None,
) -> Signer:
    """Return the signer to use.

    - with ssh-agent running (agent_socket, default $SSH_AUTH_SOCK), the agent
      key matching key_path (its .pub file), or the only supported key of the
      agent when key_path is None;
    - otherwise, or if the agent does not hold the key, the private key file
      key_path (Ed25519; passphrase-protected files need prompt and bcrypt).
    """
    path = str(key_path) if key_path else None
    if agent_socket is None:
        agent_socket = os.environ.get("SSH_AUTH_SOCK")
    signer = _from_agent(path, agent_socket)
    if signer is not None:
        return signer
    if path is None:
        msg = "no key: set key (or RVAULT_KEY, or key in the client configuration), or load the key in ssh-agent"
        raise KeyLoadError(msg)
    return Ed25519Key.read(path.removesuffix(".pub"), prompt)


def _from_agent(path: str | None, agent_socket: str | None) -> Signer | None:
    if not agent_socket:
        return None
    want = _wanted_key(path)
    if path is not None and want is None:
        return None  # no .pub file: the agent key cannot be selected
    agent = Agent(agent_socket)
    try:
        keys = agent.keys()
    except AgentError:
        if path is None:
            raise
        return None  # the agent is unusable: fall back to the key file
    if want is not None:
        return AgentSigner(agent, want) if want in keys else None
    if len(keys) == 1:
        return AgentSigner(agent, keys[0])
    if not keys:
        msg = "ssh-agent has no supported key"
        raise KeyLoadError(msg)
    msg = "ssh-agent holds several supported keys: choose one with key"
    raise KeyLoadError(msg)


def _wanted_key(path: str | None) -> PublicKey | None:
    """Return the public key of path (path.pub, or path if it is a .pub file); None without .pub file."""
    if path is None:
        return None
    pub = path if path.endswith(".pub") else path + ".pub"
    if not Path(pub).exists() and not path.endswith(".pub"):
        return None
    return PublicKey.read(pub)
