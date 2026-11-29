"""Client configuration."""

from __future__ import annotations

from pathlib import Path

import pytest

from rvault import config
from rvault.errors import ConfigError


def write(path: Path, content: str) -> Path:
    """Write a file, creating its directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def test_defaults_without_file(tmp_path: Path) -> None:
    cfg = config.load(env={"XDG_CONFIG_HOME": str(tmp_path)})
    assert cfg == config.Config(url=config.DEFAULT_URL, key=None, ca=None)


def test_environment_wins_over_the_file(tmp_path: Path) -> None:
    write(
        tmp_path / "rvault" / "client.toml",
        'url = "https://file.example"\nkey = "~/.ssh/rvault_api"\nca = "/etc/ca.pem"  # comment\n',
    )
    env = {"XDG_CONFIG_HOME": str(tmp_path), "RVAULT_URL": "https://env.example", "RVAULT_CA": ""}
    cfg = config.load(env=env)
    assert cfg.url == "https://env.example"
    assert cfg.key == str(Path.home() / ".ssh" / "rvault_api")
    assert cfg.ca == "/etc/ca.pem"


def test_explicit_path_must_exist(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="no such file"):
        config.load(tmp_path / "missing.toml", env={})


@pytest.mark.parametrize(
    ("content", "error"),
    [
        ('url = "https://x.example"\nproxy = "y"\n', "unknown key 'proxy'"),
        ("url = 1\n", "url must be a string"),
        ('url = "a\n', "read client config"),
    ],
)
def test_invalid_files(tmp_path: Path, content: str, error: str) -> None:
    path = write(tmp_path / "client.toml", content)
    with pytest.raises(ConfigError, match=error):
        config.load(path, env={})


def test_default_path(tmp_path: Path) -> None:
    assert config.default_path({"XDG_CONFIG_HOME": str(tmp_path)}) == tmp_path / "rvault" / "client.toml"
    assert config.default_path({"XDG_CONFIG_HOME": "relative"}) == Path.home() / ".config" / "rvault" / "client.toml"
