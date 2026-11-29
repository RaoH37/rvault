"""Credentials returned by the server."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class Credential:
    """A credential. content is the secret: None in the result of Client.list, never shown by repr."""

    id: int
    name: str
    description: str
    format: str
    content: str | None = field(repr=False)
    created_at: datetime
    updated_at: datetime

    @classmethod
    def from_api(cls, data: dict[str, Any]) -> Credential:
        """Build a credential from the JSON object of the API."""
        return cls(
            id=int(data["id"]),
            name=str(data["name"]),
            description=str(data.get("description", "")),
            format=str(data["format"]),
            content=data.get("credentials"),
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
        )
