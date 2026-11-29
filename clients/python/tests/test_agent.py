"""Signing through a real ssh-agent."""

from __future__ import annotations

import os
import subprocess
import time
from typing import TYPE_CHECKING

import pytest
from conftest import require

from rvault import signature
from rvault.errors import AgentError, KeyLoadError
from rvault.keys import Ed25519Key, PublicKey
from rvault.signer import AgentSigner, load_signer

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture
def agent(tmp_path: Path) -> Iterator[str]:
    """Start an ssh-agent and return its socket."""
    require("ssh-agent", "ssh-add", "ssh-keygen")
    sock = tmp_path / "agent.sock"
    proc = subprocess.Popen(["ssh-agent", "-D", "-a", str(sock)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        if sock.exists():
            break
        time.sleep(0.05)
    yield str(sock)
    proc.terminate()
    proc.wait()


def keygen(tmp_path: Path, name: str) -> Path:
    """Create an Ed25519 key."""
    path = tmp_path / name
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(path)], check=True)
    return path


def add(agent: str, path: Path) -> None:
    """Load a key in the agent."""
    subprocess.run(
        ["ssh-add", "-q", str(path)], check=True, env={**os.environ, "SSH_AUTH_SOCK": agent}, stderr=subprocess.DEVNULL
    )


def test_agent_key_matching_the_key_file(agent: str, tmp_path: Path) -> None:
    key = keygen(tmp_path, "id")
    add(agent, key)
    signer = load_signer(key, agent_socket=agent)
    assert isinstance(signer, AgentSigner)
    assert signer.public_key == PublicKey.read(f"{key}.pub")


def test_agent_signature_matches_the_key_file(agent: str, tmp_path: Path) -> None:
    # Ed25519 is deterministic: the agent and the file give the same signature.
    key = keygen(tmp_path, "id")
    add(agent, key)
    signer = load_signer(key, agent_socket=agent)
    assert signature.sshsig(signer, b"message") == signature.sshsig(Ed25519Key.read(key), b"message")


def test_only_key_of_the_agent_without_key_path(agent: str, tmp_path: Path) -> None:
    key = keygen(tmp_path, "id")
    add(agent, key)
    assert load_signer(None, agent_socket=agent).public_key == PublicKey.read(f"{key}.pub")


def test_falls_back_to_the_file_when_the_agent_lacks_the_key(agent: str, tmp_path: Path) -> None:
    assert isinstance(load_signer(keygen(tmp_path, "id"), agent_socket=agent), Ed25519Key)


def test_empty_agent(agent: str) -> None:
    with pytest.raises(KeyLoadError, match="no supported key"):
        load_signer(None, agent_socket=agent)


def test_no_agent_and_no_key(tmp_path: Path) -> None:
    with pytest.raises(AgentError):
        load_signer(None, agent_socket=str(tmp_path / "none"))
    with pytest.raises(KeyLoadError, match="no key"):
        load_signer(None, agent_socket="")


def test_several_keys_in_the_agent(agent: str, tmp_path: Path) -> None:
    add(agent, keygen(tmp_path, "a"))
    add(agent, keygen(tmp_path, "b"))
    with pytest.raises(KeyLoadError, match="several"):
        load_signer(None, agent_socket=agent)
