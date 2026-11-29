"""Shared fixtures."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from rvault.keys import Ed25519Key

VECTORS_PATH = Path(__file__).resolve().parents[3] / "spec" / "test-vectors.json"


@pytest.fixture(scope="session")
def vectors() -> dict[str, Any]:
    """Return the shared test vectors of spec/test-vectors.json."""
    data: dict[str, Any] = json.loads(VECTORS_PATH.read_text())
    return data


@pytest.fixture(scope="session")
def vector_key(vectors: dict[str, Any]) -> Ed25519Key:
    """Return the test key of the vectors."""
    return Ed25519Key.parse(vectors["key"]["private_key_openssh"])


def require(*commands: str) -> None:
    """Skip the test unless every command is in PATH."""
    for command in commands:
        if shutil.which(command) is None:
            pytest.skip(f"{command} not found")
