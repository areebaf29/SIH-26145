# Phase 8 shadow scoring

Run the scorer inside the monitoring enclave. It reads completed five-minute
feature windows from the Phase 5 exporter and emits one local JSON record per
window. The Phase 6 rules and frozen Phase 7 baseline run together. Add the
experimental logistic candidate with `--candidate` for comparison. A
`would_flag` result describes what a detector would have flagged. The command
has no alert destinations or action hooks.

```sh
uv run --locked nexguard-shadow features.jsonl \
  --baseline dataset/phase7/frozen-baseline.json \
  --candidate dataset/phase7/candidate-model.json > shadow.jsonl
```

Pass `-` for stdin to consume a stream from a feature producer. The scorer
flushes each result to stdout. Its final counters go to stderr when the input
closes. Keep the output inside the enclave. A failed run may have emitted
earlier records, so check the exit status and final summary before using a
finite export.

Use `--labeled` for Phase 7 JSONL with a feature record under `window` and a
boolean label under `anomalous`. The final summary includes true and false
positive and negative counts for each detector. The timing fields measure
detector processing time. They exclude parsing, serialization, storage and
network transport.

Each result identifies its source scope, time window, feature digest, artifact
hashes, and decisions. To remove the candidate from a lab run, restart the
scorer without `--candidate`. Use the same input and baseline hash when
comparing runs. This initial scorer uses a caller-supplied stream and does not
automatically poll the store or manage model promotion.

## Follow PostgreSQL under a supervisor

Use the Linux `nexguard-shadow-follow` command to read one authorized source
scope through a PostgreSQL role with read access. Run it as a supervised local
process inside the enclave. Choose an aligned UTC start near the backlog you
intend to process and a private local output directory.

```sh
uv run --locked nexguard-shadow-follow \
  --organization-id ORGANIZATION_UUID --site-id SITE_UUID --source-id SOURCE_UUID \
  --origin passive_sensor --start ALIGNED_RFC3339_START \
  --settle-seconds 60 --output shadow-state \
  --baseline dataset/phase7/frozen-baseline.json
```

The follower waits until each five-minute interval ends plus the settle delay.
It reads telemetry by observation time, scores the features, and atomically
commits one timestamp-named JSONL file per interval, including empty intervals.
The final line in each file holds counters and a read/score/write timing.
Stdout also reports the elapsed time through the file and directory sync.
Latency measurements exclude the configured settle delay. Events arriving after
an interval has been committed require a separate historical run.

Keep the output directory for restart and leave committed files intact. The
run manifest binds it to the source scope, start, settle delay, and baseline
hash. The process holds an exclusive local directory lock while it runs.
SIGTERM lets the current interval finish and interrupts any wait. A read or
write failure exits so a supervisor can retry the first unpublished interval.
Use `--until ALIGNED_RFC3339_END` for a finite lab replay.

### Candidate change and rollback

Review the candidate artifact for shadow use and record its SHA-256. Restart
the process with the same directory and arguments plus
`--candidate PATH --candidate-sha256 REVIEWED_SHA256`. A hash mismatch prevents
scoring. The first unpublished interval uses the candidate and records its hash.
To roll back, restart with both candidate arguments removed. Already committed
files preserve their original decisions. Candidate decisions are recorded for
comparison only. The Phase 7 logistic artifact remains unapproved for alerting.
