# Phase 7 datasets and evaluation

Use [UNB CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) for the first
temporal experiment. Download the original PCAPs and corresponding label metadata
from the publisher. The capture covers five days at one lab. Use Monday through
Wednesday for training, Thursday for validation, and Friday for testing. Monday
provides the benign fitting examples. Report per-day label counts because attack
coverage varies with the schedule. Keep the final day out of threshold selection.

Use [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html), collected
on AWS, as a candidate external evaluation environment. Confirm access to the
original capture and labels and validate their mapping before use. For site
holdout, use independent approved collection sites for training and validation,
and reserve the external environment for final testing. Separate capture days
or source UUIDs from the same environment cannot establish site generalization.

## Preprocessing and provenance

1. Keep raw captures and labeled exports in approved local storage. Record source
   URLs, file hashes, download dates, usage terms, capture timezone, collection
   environment, and how each environment maps to project scope IDs.
2. Replay supported classic Ethernet PCAPs through the existing sensor. Import
   the resulting telemetry and use the [Phase 5 exporter](../docs/FEATURES.md)
   with a fixed 300-second window. Record any format conversion and dropped
   records. Precomputed publisher CSV flow features have different semantics.
3. Map publisher flow labels to the same observed source and time intervals with
   the verified capture clock and direction. Label an exported window anomalous
   when at least one matched underlying flow is labeled attack, and benign when
   all contributing flows have confirmed benign labels. Exclude unresolved
   windows and report their counts by split. Check joins on a labeled subset
   before running the evaluation.
4. Write one JSON object per line with the exported feature record under
   `window` and the boolean label under `anomalous`. Keep each capture in one
   split and verify that no original capture or duplicated observation appears
   in multiple splits. Record export settings and input file hashes with results.

## First baseline

```sh
uv run --locked nexguard-baseline --holdout time \
  --train train.jsonl --validation validation.jsonl --test test.jsonl
```

Use `--holdout site` for disjoint organization/site pairs. The command rejects
overlapping temporal splits in time mode and repeated organization/site pairs in
site mode. It fits benign training medians for packet count, byte count, distinct
destinations, and distinct destination ports. Each observation is scored by its
largest ratio to those medians, floored at one for the denominator. The threshold
is the nearest-rank 95th percentile of benign validation scores. Only scores
strictly above the threshold predict an anomaly. The model does not use addresses,
fingerprint hashes, scope identifiers, or timestamps as predictors.

Record the confusion matrix, precision, recall, and false positives per benign
window for each held-out environment. Compare against the Phase 6 rules on the
same windows and include sample counts and unresolved labels. Public lab traffic
may differ substantially from production and operational technology networks.
A volume baseline can overflag legitimate bursts and miss low-volume anomalous
behavior. Real-data results are pending.
