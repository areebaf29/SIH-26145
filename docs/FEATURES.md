# Phase 5 network features

The exporter reads stored network flows and writes one JSON Lines record per observed source IP per UTC window. Run it inside the monitoring enclave with an operator-authorized PostgreSQL connection. For shared environments use a database role with only the required read access. The scope options filter rows for the export. Database grants control which data an operator can read.

## Export from your Phase 4 lab

Keep the Phase 4 database running and use the same terminal that has `NEXGUARD_DATABASE_URL`. From the repository root:

```sh
uv sync --locked --extra agent
uv run --locked alembic upgrade head
```

Run the migration with permission to create indexes. The migration adds an index for source-scoped time-range reads and preserves existing event rows.

Use the IDs of the flows you uploaded and choose a window range around their `observed_at` values. The example uses the live capture IDs from the Phase 2 lab. Use `--origin pcap_replay` for an export of replay events with the matching scope.

```sh
uv run --locked nexguard-features \
  --organization-id 10000000-0000-4000-8000-000000000001 \
  --site-id 10000000-0000-4000-8000-000000000002 \
  --source-id 10000000-0000-4000-8000-000000000003 \
  --origin passive_sensor \
  --start 2026-12-02T03:00:00Z --end 2026-12-02T03:10:00Z \
  --window-seconds 300 > features.jsonl
```

Use timestamps with an explicit offset. Both endpoints must align with the window length anchored at the Unix epoch. The start is inclusive and the end is exclusive. Choose a range up to 31 days. A completion message on stderr reports the number of emitted feature windows. Zero windows means no records matched that scope, origin, and time range. Check the exit status before using the export because a read failure or the per-window limit can leave partial output. Use a smaller window if the exporter reports more than 250,000 input records in one window.

Read the first records with `head -n 3 features.jsonl`. Export twice against the same stored data and options to compare reproducibility.

## Interpret a record

- `observed_source_ip` groups packets observed with the same source address in one window. It is an observation label. Shared addresses, NAT, or address changes can alter grouping.
- `features` counts Phase 2 flow records, their packets and IP-layer bytes, distinct destination addresses and ports, flows without a known destination port, protocol frequencies, and up to eight common destination services. A flow record summarizes a sensor observation window. It may represent part of a connection or several packets with the same flow key.
- `fingerprint` contains a versioned descriptor and its SHA-256 digest. The descriptor uses five-percentage-point flow share buckets, logarithmic count or ratio bands, and up to eight non-ephemeral destination services. Ports at or above 49152 share a bucket per protocol. Source and destination addresses, source ports, UUIDs, and timestamps are omitted from the descriptor.
- Matching digests mean the descriptors are equal under the same version and window length. Two different devices can have matching fingerprints, and one device can change fingerprint as its behaviour changes. Sparse windows offer limited evidence.

Each input summary contributes all of its counts to the feature window containing its `observed_at`. Empty windows emit no records. The exporter performs read-only queries. It emits features without persisting them, labels, or alert decisions. Keep exports with observed IPs within the approved enclave. Phase 7 will select representative datasets and document model splits and provenance.
