# NexGuard monitoring dashboard

The dashboard reads scoped telemetry inside the monitoring enclave.
Each account is assigned one organization, site and source. The
ingestion API is a separate process. Use a PostgreSQL account with permission
to read telemetry and give the dashboard process read access to its own shadow
output directory.

Apply the database migrations using the database migration account.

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
listener on loopback. The shell and API refresh from stored data every three
seconds and support a manual refresh.

Telemetry activity counts database receipts in the current UTC hour and 23
earlier hourly buckets. The timeline pages through observation and receipt details. The last-receipt card reports data freshness. A
source can be quiet while its collector is running.

Detector totals read the latest 12 committed Phase 8 summaries for the
configured source. Each denominator counts only intervals where that detector
was enabled. Shadow flags are review signals. Receiver rule findings populate the alert ledger. Empty telemetry, unsettled shadow output,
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

## Interactive monitoring console

The current console has Overview, Network traffic, Threat alerts, Event timeline,
Evidence integrity and Signal path views. Overview polls every three seconds.
Select a graph interval and unit, open a minute or receipt, or follow a finding
to its evidence. The timeline includes both telemetry receipts and detections,
with keyset pagination through all retained records. Enable sound in the
browser for an audible notification on newly observed findings. Paging
through history pauses list replacement; Refresh returns to the newest page.

Upgrade the schema with `uv run --locked alembic upgrade head`. On an existing
Phase 14 system, the database administrator must also run:

```sql
GRANT SELECT, INSERT ON alert_blocks TO nxingest;
GRANT SELECT ON alert_blocks TO nxdash;
```

The receiver inserts telemetry and first-crossing findings in one transaction.
Duplicate deliveries preserve both the original receipt and alert. New input
evaluates its affected five-minute observation windows; migration alone does
not scan the entire historical database. The detectors distinguish many
destination ports, many destination addresses, concentrated incoming volume
(64 MiB per five minutes), and repeated authentication failures (10 reports
from a source). Multiple source addresses contributing to a volume finding
produce a possible distributed DoS finding. These are rule-based hypotheses.
Brute-force evidence requires authorized endpoint reports with event type
`authentication_failure` and source and destination IPs; the basic metrics
agent does not collect OS sign-in logs. No payload inspection is required.

An optional site policy highlights traffic to a restricted TCP service. Set
`NEXGUARD_RESTRICTED_TCP_SCOPE` to the exact organization/site/source UUIDs
joined by slashes, `NEXGUARD_RESTRICTED_TCP_DESTINATION` to the destination IP
and `NEXGUARD_RESTRICTED_TCP_PORT` to the service port in the receiver.
For each finding the database preserves the measurement, threshold, source
scope, timestamps and fingerprints for up to 512 contributing records.
The detail page reports both total matches and the verified evidence count.

The source ledger links append-only blocks by SHA-256. Use **Verify full
chain** to check history. On a separate trusted signing system run
`python -m nexguard.checkpoint --organization-id UUID --site-id UUID --source-id UUID --private-key KEY --output HEAD`
with read-only database access. Publish HEAD beside the scope's evidence ZIP
as SOURCE_UUID.checkpoint.json. Configure the separately trusted Ed25519
public key and retain a copy of the signed checkpoint outside the database.
The verifier checks the chain prefix against the supplied checkpoint; without
one it reports local verification. This is a single-enclave ledger. The UI's
three-second polling does not guarantee notification while the browser sleeps.
Physical one-way enforcement and site-specific thresholds require site testing.

### Live sensor health

For a same-host lab, create a directory with `mkdir -p .nexguard/heartbeats`,
export `NEXGUARD_DASHBOARD_HEARTBEAT_DIRECTORY="$PWD/.nexguard/heartbeats"` before
starting the dashboard, and append `--heartbeat-directory "$PWD/.nexguard/heartbeats"`
to the live sensor command. Use the dashboard account's organization, site and
source IDs. Each sensor requires its own source identity. The systemd install
uses `/var/lib/nexguard/heartbeats` and grants the dashboard group read access.
Run the sensor with that directory and give its service user ownership of the
directory when running as a dedicated user. Keep the directory writable only by
trusted sensor operators. For separate hosts, arrange one-way transfer of the
snapshots and synchronize their clocks.

All six pages display a heartbeat timestamp, last received live flow, and age
of the last dashboard snapshot. The live sensor publishes a heartbeat every
10 seconds by default, including during idle periods. Three missed intervals
mark the heartbeat overdue. A graceful exit publishes a stopped state. A flow
receipt within the last minute counts as recent. Replayed traffic does not
refresh either indicator. A healthy heartbeat confirms the capture loop is
running; it cannot establish that the upstream mirror is delivering packets.

For server-side notification delivery, incident acknowledgement, optional Windows/Linux sign-in evidence and overlapping rule windows, see the [monitoring pilot](PILOT.md).
