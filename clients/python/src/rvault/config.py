"""Client configuration, shared with the rvault command (spec/PROTOCOL.md, section 6).

Precedence: explicit options > environment (RVAULT_URL, RVAULT_KEY,
RVAULT_CA) > configuration file > defaults.
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from rvault.errors import ConfigError

if TYPE_CHECKING:
    from collections.abc import Mapping

DEFAULT_URL = "http://localhost:12345"
"""Server URL used when none is configured."""

_ENV_VARS = {"url": "RVAULT_URL", "key": "RVAULT_KEY", "ca": "RVAULT_CA"}


@dataclass(frozen=True)
class Config:
    """Server URL, private key file and extra CA bundle (PEM)."""

    url: str = DEFAULT_URL
    key: str | None = None
    ca: str | None = None


def default_path(env: Mapping[str, str] | None = None) -> Path:
    """Return $XDG_CONFIG_HOME/rvault/client.toml (default ~/.config/rvault/client.toml)."""
    env = os.environ if env is None else env
    base = Path(env.get("XDG_CONFIG_HOME", ""))
    if not base.is_absolute():
        base = Path.home() / ".config"
    return base / "rvault" / "client.toml"


def load(path: str | Path | None = None, env: Mapping[str, str] | None = None) -> Config:
    """Load the configuration.

    Without path, the default file is read if it exists; an explicit path
    must exist.
    """
    env = os.environ if env is None else env
    values = _read_file(Path(path) if path else default_path(env), required=path is not None)
    values.update({name: env[var] for name, var in _ENV_VARS.items() if env.get(var)})
    return Config(
        url=values.get("url") or DEFAULT_URL,
        key=expand_home(values.get("key")),
        ca=expand_home(values.get("ca")),
    )


def expand_home(path: str | None) -> str | None:
    """Replace a leading "~/" with the home directory; "" gives None."""
    if not path:
        return None
    if path.startswith("~/"):
        return str(Path.home() / path[2:])
    return path


def _read_file(path: Path, *, required: bool) -> dict[str, str]:
    try:
        with path.open("rb") as f:
            data = tomllib.load(f)
    except FileNotFoundError as e:
        if required:
            msg = f"read client config {path}: no such file"
            raise ConfigError(msg) from e
        return {}
    except (OSError, tomllib.TOMLDecodeError) as e:
        msg = f"read client config {path}: {e}"
        raise ConfigError(msg) from e
    for name, value in data.items():
        if name not in _ENV_VARS:
            msg = f"client config {path}: unknown key {name!r}"
            raise ConfigError(msg)
        if not isinstance(value, str):
            msg = f"client config {path}: {name} must be a string"
            raise ConfigError(msg)
    return dict(data)
