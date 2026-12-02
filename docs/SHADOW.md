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
