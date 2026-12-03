# Phase 7 final evaluation

**Decision: do not promote the trained model.** Logistic regression ranked
first on validation and detected all 40 attack-labeled summaries in the later
IoT-23 capture. On the independent CICIDS2017 capture, it also flagged 1,423 of
1,552 benign summaries (91.7%). The same alert threshold transferred poorly
between environments.

| Holdout | Detector | Attack-labeled summaries caught | Benign summaries flagged |
| --- | --- | ---: | ---: |
| Later IoT-23 capture | Logistic regression | 40 / 40 | 1 / 73 |
| Later IoT-23 capture | Frozen median-ratio baseline | 0 / 40 | 0 / 73 |
| Later IoT-23 capture | Phase 6 rules | 0 / 40 | 0 / 73 |
| Independent CICIDS2017 capture | Logistic regression | 6 / 6 | 1,423 / 1,552 |
| Independent CICIDS2017 capture | Frozen median-ratio baseline | 6 / 6 | 67 / 1,552 |
| Independent CICIDS2017 capture | Phase 6 rules | 3 / 6 | 41 / 1,552 |

[Candidate parameters](candidate-model.json) · [Full metrics](results.json)

## Dataset boundaries

- **Training.** IoT-23 scenarios 3-1, 8-1, and 20-1 supplied 6,430 labeled
  summaries, with 2,010 positive.
- **Validation.** Later IoT-23 scenarios 21-1 and 34-1 supplied 1,667 labeled
  summaries, with 1,146 positive. The candidates used the same data and ten
  log-transformed features based on traffic counts, ratios, and protocol shares.
  For each candidate, the alert threshold was the nearest-rank 95th percentile
  of benign validation scores. Rank by recall at that threshold, then by average
  precision. Logistic regression ranked first with 99.9% recall, a 3.1%
  false-positive rate, and 0.9957 average precision. The depth-four tree ranked
  second with 88.3% recall, a 0.38% false-positive rate, and 0.9890 average precision.
- **Temporal holdout.** IoT-23 scenario 44-1 used the first 134,217,728 bytes of
  the publisher's PCAP, ending at the last complete record in the slice. Replay
  covered 20:06:26–21:51:29 UTC on 2019-01-10. The PCAP used for replay had
  SHA-256 `496792d4aa206542ff524862c0fc38f702731ea8d75ef1201061fc8bbd878b9`.
- **External site holdout.** CICIDS2017 Thursday used capture bytes
  3,500,000,000–3,768,435,455 and the Thursday morning labeled flow parquet from
  the mirror pinned at `70bac6246d99cf046186a02e1cce6883e2ffe7ea`. Converted
  complete packet blocks to classic Ethernet PCAP, preserving timestamps.
  Three complete five-minute blocks starting at 12:25 UTC on 2017-07-06 were
  eligible. Nineteen unresolved summaries were excluded. The converted PCAP had
  SHA-256 `32e2ebdacfe1d0875570cc70903684d28f92dba6c544c06a7d5748a1a4a1a182`.

The temporal holdout is later within the IoT-23 lab. The external test uses a
different lab and dataset. Counts are per five-minute source summary, so
multiple positives can come from the same underlying connection. Both holdouts
cover selected capture segments and the independent site has only six positive
summaries. These measurements provide no production qualification.

Sources: [CTU IoT-23 v2](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/) ·
[CICIDS2017 publisher](https://www.unb.ca/cic/datasets/ids-2017.html) ·
[Pinned CICIDS2017 capture and label mirror](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea)

## Reproduce from offline capture files

Use distinct source UUIDs per capture and distinct site UUIDs for the two labs.
Run `nexguard-sensor replay` on each classic Ethernet PCAP to produce
`flows.jsonl`. The script below uses the publisher label timestamps and keeps
only complete, aligned five-minute intervals. A window is labeled positive when
it contains a flow summary that matches only malicious labels. It is labeled
benign when all contributing flow summaries match only benign labels.
Unmatched or ambiguous windows without a positive match are excluded.

```sh
uv run --locked --with duckdb==2.0.1 python dataset/phase7/prepare_windows.py \
  --format iot23 --capture capture.pcap --flows flows.jsonl \
  --labels labels.log --output scenario.features.jsonl
```

For CICIDS2017, use `--format cicids2017` and the labeled traffic-flow parquet
containing timestamp, IP, port, protocol, duration, and label fields. The
curated ML feature CSV does not contain the required join keys.

```sh
uv run --locked --with scikit-learn==1.8.0 python dataset/phase7/train_candidates.py \
  --train 3-1.features.jsonl 8-1.features.jsonl 20-1.features.jsonl \
  --validation 21-1.features.jsonl 34-1.features.jsonl \
  --temporal-test 44-1.features.jsonl --external-test thursday.features.jsonl \
  --frozen-baseline dataset/phase7/frozen-baseline.json \
  --model-out candidate-model.json > results.json
```

The trainer exports JSON coefficients and threshold and checks that their scores
match the fitted estimator. The tracked model and metrics were reproduced with
scikit-learn 1.8.0, NumPy 2.5.5, and SciPy 1.18.1. Keep packet captures, raw
labels, and per-source feature JSONL out of Git.

## LightGBM follow-up

The expanded comparison adds LightGBM 4.6.0, a class-balanced gradient-boosted
classifier with 50 trees, learning rate 0.05, depth 3, at most eight leaves per
tree and at least 30 training examples per leaf. To reproduce it, add
`--with lightgbm==4.6.0` to the uv options above and
`--lightgbm-out lightgbm-model.json` to the script arguments. Use a separate
output directory for this run. The classifier uses the same predictors,
log1p transform, capture-disjoint splits, threshold calibration and validation
ranking as the original candidates. The optional model export includes the
native booster text, ordered feature names and strict decision threshold.

LightGBM ranked second by validation recall (95.2%), between logistic
regression (99.9%) and the single decision tree (88.3%). On the later IoT-23
slice it caught 40/40 attack windows and flagged 1/73 benign windows. On
CICIDS2017 it caught 6/6 attack windows and flagged 1,303/1,552 benign windows.
These previously examined test slices support retrospective comparison. A
promotion decision needs fresh independent captures. The LightGBM artifact is
for offline evaluation.
