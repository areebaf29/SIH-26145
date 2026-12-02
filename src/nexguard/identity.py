"""Operator-provisioned dashboard accounts with high-entropy access secrets."""

import json
import secrets
from hashlib import sha256
from pathlib import Path
from typing import Literal
from uuid import UUID

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter


class Account(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    username: str = Field(pattern=r"^[A-Za-z0-9_.-]{1,64}$")
    token_sha256: str = Field(pattern=r"^[0-9a-f]{64}$", exclude=True)
    organization_id: UUID
    site_id: UUID
    source_id: UUID
    role: Literal["viewer", "exporter", "uploader"]

    def scope(self) -> dict[str, UUID]:
        return {key: getattr(self, key) for key in ("organization_id", "site_id", "source_id")}

    def require(self, role: str) -> None:
        if self.role != role:
            raise HTTPException(403, "Permission denied")


def load_accounts(path: Path) -> dict[str, Account]:
    records = TypeAdapter(list[Account]).validate_json(path.read_bytes())
    accounts = {record.username: record for record in records}
    if not accounts or len(accounts) != len(records) or len({a.token_sha256 for a in records}) != len(records):
        raise ValueError("Account registry must have distinct usernames and credentials")
    return accounts


if __name__ == "__main__":
    token = secrets.token_urlsafe(32)
    print(json.dumps({"password": token, "token_sha256": sha256(token.encode()).hexdigest()}))
