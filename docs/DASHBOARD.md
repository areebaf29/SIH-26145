# Phase 9 SOC dashboard

The dashboard is a read-only, loopback application for the monitoring enclave.
It uses one organization, site, and source scope selected at launch. The
ingestion API is a separate process. Use a PostgreSQL account with permission
to read telemetry and give the dashboard process read access to its own shadow
output directory.

Apply the new receipt index migration using the database migration account.

```sh
uv run --locked alembic upgrade head
```

Set `NEXGUARD_DATABASE_URL` to the read-only PostgreSQL connection and supply
the dashboard settings in the process environment.

| Setting | Value |
| --- | --- |
| `NEXGUARD_DASHBOARD_ORGANIZATION_ID` | Organization UUID |
| `NEXGUARD_DASHBOARD_SITE_ID` | Site UUID |
| `NEXGUARD_DASHBOARD_SOURCE_ID` | Source UUID |
| `NEXGUARD_DASHBOARD_PASSWORD` | Random operator password of at least 24 characters, supplied as a secret |
| `NEXGUARD_DASHBOARD_SHADOW_DIRECTORY` | Optional Phase 8 output directory for the same source |

```sh
uv run --locked uvicorn nexguard.dashboard:create_app --factory --host 127.0.0.1 --port 8101
```

Open `http://127.0.0.1:8101/` from inside the enclave and sign in as
`operator` with the configured password. Keep this Basic-authenticated HTTP
listener on loopback. The shell and API refresh from stored data every 30
seconds and support a manual refresh.

Telemetry activity counts database receipts in the current UTC hour and 23
earlier hourly buckets. The recent table gives observation and receipt times
for the latest 12 records. The last-receipt card reports data freshness. A
source can be quiet while its collector is running.

Detector totals read the latest 12 committed Phase 8 summaries for the
configured source. Each denominator counts only intervals where that detector
was enabled. Shadow flags are review signals, and the production alert area
has an explicit unconfigured state. Empty telemetry, unsettled shadow output,
scope mismatches and temporary failures have distinct readouts.

## Phase 12 multi-user setup on Linux

Set `NEXGUARD_DASHBOARD_ACCOUNTS_FILE` to an operator-managed JSON registry.
This selects multi-user mode. The legacy operator login works only when the
registry setting is absent. A registry error prevents startup. Each account
has one organization, site, source and role. Every role can view its own
telemetry. A viewer can only read the overview. An exporter can also download
published evidence. An uploader can also submit a capture and read their own
job results.

Run this once per account in a private terminal to generate a random Basic
password and its SHA-256 digest. Give the password to its owner and put only
the digest in the registry. Restart the service after edits or revocations.

```sh
umask 077
uv run --locked python -m nexguard.identity
```

Example registry structure (replace the digest and UUIDs with the account's
assigned values). Use a different generated password for each account.

```json
[{
  "username": "analyst",
  "role": "viewer",
  "organization_id": "10000000-0000-4000-8000-000000000001",
  "site_id": "10000000-0000-4000-8000-000000000002",
  "source_id": "10000000-0000-4000-8000-000000000003",
  "token_sha256": "<64 lowercase hexadecimal characters>"
}]
```

```sh
export NEXGUARD_DASHBOARD_ACCOUNTS_FILE="$PWD/.nexguard/accounts.json"
uv run --locked uvicorn nexguard.dashboard:create_app --factory --host 127.0.0.1 --port 8101 --workers 1
```

Supply the usual read-only database URL. In registry mode place shadow output
under `NEXGUARD_DASHBOARD_SHADOW_DIRECTORY/<organization>/<site>/<source>/`.
Keep credentials and operator-managed files outside user-writable directories.
Use loopback for the lab and authenticated TLS transport for remote connections.

### Evidence downloads

Use the Phase 11 exporter on a separate trusted host or OS account. Publish
the resulting ZIP as `<evidence-directory>/<organization>/<site>/<source>.zip`
and configure `NEXGUARD_DASHBOARD_EVIDENCE_DIRECTORY` and
`NEXGUARD_DASHBOARD_EVIDENCE_PUBLIC_KEY`. Give the dashboard read access to
both. Keep the private signing key with the publisher. The dashboard checks
the signature, payload hashes and signed report scope before sending the same
bytes from `GET /api/evidence`. Web downloads are limited to 16 MiB per ZIP.
Direct CLI export remains a trusted host operation requiring database and
signing-key access.

### Capture jobs

An uploader can select an authorized classic Ethernet PCAP in the dashboard.
The web API also accepts the file as the raw body of `POST /api/upload-jobs`
with content type `application/vnd.tcpdump.pcap`. The call returns a job ID
and frame counts. Retrieve the summary using `GET /api/upload-jobs/<job_id>`
with the same account. This workflow reads captures offline and returns
aggregate counts. The service never sends packets or stores the raw capture.

The lab accepts up to 1 MiB per request and processes at most two uploads
at once per process. A short-lived Linux child process reads stdin with CPU,
address-space and wall-clock limits. Before parsing, it installs a Linux
seccomp allowlist through libseccomp.so.2. The parser cannot open files,
create sockets or start processes. Missing isolation fails the upload closed. Results are held in process memory for
up to an hour of access, with the most recent 32 per user available. Restart
clears them. Use one application worker. Application-level scope checks,
a shared OS identity for the child process and operator-managed provisioning
are lab boundaries. Production isolation qualification, identity lifecycle and
multi-instance qualification remain open.
