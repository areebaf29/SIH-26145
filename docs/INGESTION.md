# Phase 4 lab ingestion

Use this runbook on a Bash or Zsh lab host with Python 3.12 via `uv` and access to local Docker or a disposable PostgreSQL 17 database. It uses a loopback API and PostgreSQL for one local demonstration. Keep the passive uploader, API, and database on the receive side of the strict one-way boundary.

## Start PostgreSQL and apply the migration

Run from the project root. The Docker command starts a disposable database with a generated password. You can instead set `NEXGUARD_DATABASE_URL` to a PostgreSQL database provisioned for this lab.

```sh
uv sync --locked --extra agent
export POSTGRES_PASSWORD="$(uv run --locked python -c 'import secrets; print(secrets.token_urlsafe(24))')"
docker run -d --rm --name nexguard-lab-postgres \
  -p 127.0.0.1:55432:5432 -e POSTGRES_PASSWORD \
  -e POSTGRES_USER=nexguard -e POSTGRES_DB=nexguard postgres:17
export NEXGUARD_DATABASE_URL="postgresql+psycopg://nexguard:${POSTGRES_PASSWORD}@127.0.0.1:55432/nexguard"
```

When `docker exec nexguard-lab-postgres pg_isready -U nexguard -d nexguard` reports accepting connections, run:

```sh
uv run --locked alembic upgrade head
```

## Create lab credentials and start the API

Use fresh tokens for each lab. Each credential authorizes one organization, site, source, and origin. The file stores only the SHA-256 digests of the tokens. Keep the tokens in the shell environment and use a private directory for the registry. The example authorizes the scope IDs used in the existing live sensor and endpoint demos. To upload a replay file, set `NEXGUARD_LAB_FLOW_ORIGIN=pcap_replay` before generating credentials and use the matching scope.

```sh
umask 077
mkdir -p .nexguard
export NEXGUARD_INGEST_CREDENTIALS_FILE="$PWD/.nexguard/credentials.json"
export NEXGUARD_AGENT_TOKEN="$(uv run --locked python -c 'import secrets; print(secrets.token_urlsafe(32))')"
export NEXGUARD_PASSIVE_TOKEN="$(uv run --locked python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run --locked python - <<'PY'
import hashlib
import json
import os
from pathlib import Path

def entry(origin, token_variable, prefix):
    return {
        "origin": origin,
        "token_sha256": hashlib.sha256(os.environ[token_variable].encode()).hexdigest(),
        "organization_id": f"{prefix}0000000-0000-4000-8000-000000000001",
        "site_id": f"{prefix}0000000-0000-4000-8000-000000000002",
        "source_id": f"{prefix}0000000-0000-4000-8000-000000000003",
    }

credentials = [
    entry("endpoint_agent", "NEXGUARD_AGENT_TOKEN", 2),
    entry(os.getenv("NEXGUARD_LAB_FLOW_ORIGIN", "passive_sensor"), "NEXGUARD_PASSIVE_TOKEN", 1),
]
with Path(os.environ["NEXGUARD_INGEST_CREDENTIALS_FILE"]).open("x", encoding="utf-8") as file:
    json.dump(credentials, file)
PY
```

Start the API in the background so your terminal retains the lab tokens:

```sh
env -u NEXGUARD_AGENT_TOKEN -u NEXGUARD_PASSIVE_TOKEN \
  uv run --locked uvicorn nexguard.api:create_app --factory --host 127.0.0.1 --port 8100 &
nexguard_lab_api_pid=$!
curl http://127.0.0.1:8100/healthz
```

If the first health request arrives before startup, retry it. Keep the lab loopback-only. For an approved deployment beyond loopback, configure TLS and network restrictions before exposing the API, and use authenticated PostgreSQL connections with certificate verification. Run migrations as a separate role and give the API role only the required SELECT and INSERT permissions.

## Send events and verify storage

Send one host sample from a fresh local spool:

```sh
uv run --locked --extra agent nexguard-agent \
  --spool .nexguard/phase4-agent.sqlite --samples 1 --interval 1 \
  --receiver http://127.0.0.1:8100/v1/telemetry/endpoint \
  --organization-id 20000000-0000-4000-8000-000000000001 \
  --site-id 20000000-0000-4000-8000-000000000002 \
  --source-id 20000000-0000-4000-8000-000000000003
```

The final health report should show `acknowledged: 1` and `queued: 0`. Upload your completed Phase 2 capture, saved as `flows.jsonl`:

```sh
uv run --locked nexguard-upload-flows flows.jsonl \
  --receiver http://127.0.0.1:8100/v1/telemetry/passive
```

The upload reports how many events the API acknowledged. Repeating it safely acknowledges the same event IDs. Check the stored counts, upload again, then verify that the passive count is unchanged:

```sh
docker exec nexguard-lab-postgres psql -U nexguard -d nexguard \
  -c 'SELECT origin, count(*) FROM telemetry_events GROUP BY origin ORDER BY origin;'
```

Run this last query after restarting the API to check that the stored events survive an API restart. The database must stay running for the demonstration. To end the lab API process, use `kill "$nexguard_lab_api_pid"`. The disposable database goes away when its container is stopped.

For automated PostgreSQL verification, point `NEXGUARD_TEST_DATABASE_URL` to a separate disposable database and run `uv run --locked --extra agent pytest tests/integration/test_ingestion_postgres.py`.
