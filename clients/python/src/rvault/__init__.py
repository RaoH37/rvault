"""Client library of rvault, a credentials vault with an SSH-signed API.

import rvault

client = rvault.client()           # RVAULT_URL, RVAULT_KEY, ~/.config/rvault/client.toml
client.raw("my-service")           # the secret
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from rvault.client import Client
from rvault.config import Config
from rvault.credential import Credential
from rvault.errors import (
    AgentError,
    APIError,
    ConfigError,
    ForbiddenError,
    KeyLoadError,
    NotFoundError,
    RvaultError,
    UnauthorizedError,
)

if TYPE_CHECKING:
    from collections.abc import Mapping
    from pathlib import Path

__version__ = "0.1.0"

__all__ = [
    "APIError",
    "AgentError",
    "Client",
    "Config",
    "ConfigError",
    "Credential",
    "ForbiddenError",
    "KeyLoadError",
    "NotFoundError",
    "RvaultError",
    "UnauthorizedError",
    "__version__",
    "client",
]


def client(
    path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    **options: Any,  # noqa: ANN401 (the options of Client)
) -> Client:
    """Shortcut for Client.from_config."""
    return Client.from_config(path, env, **options)
