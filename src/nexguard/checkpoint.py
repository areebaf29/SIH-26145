"""Verify a scoped alert chain and sign its tip for independent safekeeping."""

import argparse
import base64
import json
from pathlib import Path
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)
from sqlalchemy import select

from nexguard.config import Settings
from nexguard.database import alert_blocks, database_engine, postgres_url
from nexguard.monitoring import GENESIS, KEYS, digest, scoped


def canonical(body):
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def verify_chain(conn, scope, anchor=None):
    """Check the full local prefix and, when provided, the independently signed head."""
    height, previous, matched = 0, GENESIS, False
    scope_text = {k: str(scope[k]) for k in KEYS}
    query = (
        select(alert_blocks)
        .where(*scoped(alert_blocks, scope))
        .order_by(alert_blocks.c.height)
    )
    with conn.execution_options(stream_results=True).execute(query) as rows:
        for row in rows.mappings():
            height += 1
            if (
                row["height"] != height
                or row["previous_hash"] != previous
                or row["record"]["scope"] != scope_text
                or digest([height, previous, row["record"]]) != row["block_hash"]
            ):
                raise ValueError(f"Broken chain at block {height}")
            previous = row["block_hash"]
            if anchor and (height, previous) == (anchor["height"], anchor["head"]):
                matched = True
    if anchor and (not matched or anchor["scope"] != scope_text):
        raise ValueError("Signed checkpoint does not match the stored chain")
    return {"version": 1, "scope": scope_text, "height": height, "head": previous}


def read_anchor(path, public_key):
    obj = json.loads(path.read_bytes())
    body = obj["checkpoint"]
    key = load_pem_public_key(public_key.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected Ed25519 verification key")
    try:
        key.verify(base64.b64decode(obj["signature"], validate=True), canonical(body))
    except InvalidSignature:
        raise ValueError("Invalid checkpoint signature") from None
    return body


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for k in KEYS:
        parser.add_argument("--" + k.replace("_", "-"), required=True, type=UUID)
    parser.add_argument("--private-key", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    scope = {k: getattr(args, k) for k in KEYS}
    key = load_pem_private_key(args.private_key.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        parser.error("expected a private Ed25519 key")
    database_url = Settings().database_url
    if database_url is None:
        parser.error("set NEXGUARD_DATABASE_URL before signing a checkpoint")
    engine = database_engine(postgres_url(database_url.get_secret_value()))
    try:
        with engine.connect() as conn:
            head = verify_chain(conn, scope)
    finally:
        engine.dispose()
    if head["height"] == 0:
        parser.error("no alert blocks to sign")
    payload = {
        "checkpoint": head,
        "signature": base64.b64encode(key.sign(canonical(head))).decode(),
    }
    with args.output.open("x") as stream:
        stream.write(json.dumps(payload) + "\n")


if __name__ == "__main__":
    main()
