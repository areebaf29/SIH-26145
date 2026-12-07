# NexGuard AI development progress

## Phase 0 · Repository audit · Complete

- **Completed work** — Inventoried the six tracked files on `main` at [`67905bf8`](https://github.com/areebaf29/SIH-26145/commit/67905bf84f2d7f19c9568bd3e9db09468a384b10), reviewed the dependencies, diagrams, and dataset notes, and mapped the gaps against the master project context.
- **Verification** — The GitHub recursive tree returned six tracked files with no truncation. The audit found no runnable application, automated test suite, or CI workflow. Application tests were therefore unavailable.
- **Architectural decisions** — Carry forward the strict unidirectional SIH26145 monitoring boundary and keep optional endpoint telemetry on a separate path. The modular monolith and technology stack are proposals for Phase 1 review.
- **Limitations** — The audit covers tracked repository content and visible GitHub metadata. Runtime behaviour, performance, and physical one-way enforcement remain unverified.
- **Next steps** — Phase 1 awaits approval. Define the architecture and roadmap, the development foundation, and the first testable event contract.

## Documentation handoff · Complete

- Saved the original planning document as `docs/PROJECT_CONTEXT.md`. Its historical status and immediate-task sections describe the handoff before the audit. This progress log records the current status.
- Added root instructions for reading the project documents and recording actual verification results after each approved phase. `docs/ARCHITECTURE.md` and `docs/ROADMAP.md` remain Phase 1 deliverables.

## Phase 1 · Development foundation · Complete

- **Completed work** — Added a Python 3.12 package, locked development setup, loopback FastAPI liveness endpoint, versioned telemetry validation, and a CI workflow. Wrote the architecture, roadmap, contributing guide, and security policy.
- **Verification** — In a fresh Linux Python 3.12.14 environment, `uv sync --locked` succeeded and `uv run --locked pytest` passed all 20 tests. A live Uvicorn smoke check at `127.0.0.1:8100` returned HTTP 200 with `{"status":"ok"}` from `/healthz` and HTTP 404 from `/docs` with default settings.
- **Architectural decisions** — Start with a modular monolith and typed event envelopes. Passive observation, PCAP replay, and endpoint events have explicit origins. Require organization, site, and source identifiers while reserving identity verification and durable persistence for authenticated ingestion.
- **Limitations** — The API exposes liveness only by default. It has no telemetry intake, database, sensor, detector, or dashboard. Verification did not include Windows, VMware, or physical one-way equipment.
- **Next steps** — Review Phase 1 before approving Phase 2. The first Phase 2 check is an authorized offline capture replay through the network event contract, followed by receive-side sensor validation.

## Phase 2 · Passive network sensor · Implemented and verified in an isolated lab

- **Completed work** — Added a streaming classic Ethernet PCAP reader, Linux receive-side packet capture, bounded directional flow windows, and structured health reporting. Both paths emit schema-v1 JSON Lines with distinct origins.
- **Verification** — On Linux Python 3.12.14, `uv run --locked pytest` passed 30 tests and skipped the privileged live smoke test. Replay tests used clearly synthetic captures and verified IP metadata, counters, timestamp handling, replay IDs, and malformed-input handling. The installed console entry point showed both modes. The local live command returned `Operation not permitted` because this workspace lacks `CAP_NET_RAW`. [GitHub Actions](https://github.com/areebaf29/SIH-26145/actions/runs/46730846092) passed the separate Linux packet-socket smoke test in an isolated loopback namespace. It verified two capture runs, 16 received datagrams per run, periodic health reports, zero socket drops at the test rate, and graceful SIGTERM shutdown and restart.
- **Architectural decisions** — Keep collection independent of the API. Emit metadata to stdout and diagnostics to stderr. Use one explicitly bound receive-side interface and expose kernel socket drop counts in live mode.
- **Limitations** — The live lab check used loopback. No authorized site capture, VMware receive interface, or physical one-way hardware was available. Loss before the packet socket and sustained performance at site traffic rates remain unverified.
- **Next steps** — Validate on an authorized receive-side lab interface before acceptance for strict SIH monitoring. Phase 3 remains pending review and approval.

## Phase 3 · Optional endpoint agent · Implemented and verified on Linux and Windows

- **Completed work** — Added an optional Windows and Linux agent for CPU, memory, and uptime metrics. The resident process stores versioned events in a bounded SQLite spool, reports health, and can deliver to an explicitly configured receiver. Phases 1–2 were fast-forwarded to `main` with approval.
- **Verification** — On Linux Python 3.12.14, `uv sync --locked --extra agent` succeeded and `uv run --locked --extra agent pytest` returned 40 passed and one skipped. The skipped test is the privileged passive-capture smoke test. Agent tests covered actual OS metrics, bounded queues, forced-stop recovery, scope and receiver binding, HTTP 503 retry, acknowledgement, and redirect rejection against local fixtures. The installed entry point also persisted a valid event in a separate local smoke test. [GitHub Actions](https://github.com/areebaf29/SIH-26145/actions/runs/46733447797) passed the Linux and Windows suites, and Linux passed the separate isolated live sensor smoke test.
- **Architectural decisions** — Keep the agent process and outbound transport separate from the passive sensor. Use operator-provisioned scope and tokens, retain event IDs across retries, and require HTTPS outside an explicitly configured literal loopback lab endpoint.
- **Limitations** — The production receiver and enrollment are pending. Tests of the delivery path used a loopback fixture. Managed credential rotation, OS service installers, richer telemetry, and physical one-way acceptance remain outside this phase.
- **Next steps** — Review Phase 3. Phase 4 will add an authenticated, idempotent endpoint receiver and a separate passive ingestion path to durable backend storage.

## Phase 4 · Authenticated ingestion and PostgreSQL · Implemented and verified

- **Completed work** — Fast-forwarded verified Phase 3 to `main` with approval. Added authenticated endpoint and passive ingestion routes, a completed-flow JSONL uploader, a source-scoped credential registry, and PostgreSQL storage with an Alembic migration. Added the lab ingestion runbook and an isolated PostgreSQL CI job.
- **Verification** — PostgreSQL 17 ran in a disposable container. `alembic upgrade head` succeeded and `alembic check` reported no missing migration operations. On Linux Python 3.12.14, the full suite with PostgreSQL enabled returned 47 passed and one skipped. The local environment skipped the privileged live sensor test. Tests verified both real producer commands over loopback, safe retry after API restart, concurrent duplicate requests, scope and origin rejection, whole-batch rollback, and HTTP 503 on database refusal. [GitHub Actions](https://github.com/areebaf29/SIH-26145/actions/runs/46739673549) passed Linux, Windows, and the separate PostgreSQL integration job.
- **Architectural decisions** — Keep endpoint and passive credentials and routes distinct. Authorize writes by organization, site, source, and event origin. Rely on PostgreSQL's scoped primary key and transactional commits for ingestion idempotency.
- **Limitations** — Source credentials are operator-provisioned and loaded at API startup. The lab uses loopback; production TLS, remote site deployment, managed credential issuance, and analyst access remain future work. The passive uploader forwards completed files from the receive side; a persistent live spool and transport are outside this phase.
- **Next steps** — Review Phase 4. Phase 5 will define reproducible feature windows and behavioural fingerprints over the stored events.

## Phase 5 · Network features and behavioural fingerprints · Implemented and verified

- **Completed work** — Added a read-only PostgreSQL export command for UTC feature windows and versioned behavioural fingerprints, an index migration for its scoped queries, and a lab runbook.
- **Verification** — On Linux Python 3.12.14 with a disposable PostgreSQL 17 database, `uv run --locked --extra agent pytest` returned 54 passed and one skipped. The skip was the privileged passive-capture smoke test. The PostgreSQL export test verified identical output on repeated exports, equal fingerprints for an address change, and exclusion of unrequested scopes, origins, and upper-bound events. Unit tests also covered counts, window boundaries, and fingerprint changes when services changed. Upgrading from the Phase 4 migration preserved all 11 fixture rows, and `alembic check` found no schema differences. [GitHub Actions](https://github.com/areebaf29/SIH-26145/actions/runs/46745008575) passed the Linux and Windows suites, the isolated live sensor check, and the PostgreSQL integration job.
- **Architectural decisions** — Keep feature exports inside the monitoring enclave. Group by observed source address for analysis, while excluding literal IP addresses, scope IDs, and timestamps from the versioned fingerprint descriptor. Reuse the existing PostgreSQL store and add no runtime dependency.
- **Limitations** — Tests used synthetic flow fixtures. Equal fingerprints identify equal summaries under the same descriptor version and window length, while device attribution and field performance require additional evidence. Features are generated on demand and carry no detection decisions.
- **Next steps** — Review Phase 5. Phase 6 will use the feature windows for explainable rule-based findings. Dataset selection and model evaluation remain Phase 7.

## Phase 6 · Rule-based findings · Implemented and verified

- **Completed work** — Added an enclave-local rule engine and JSONL command for distinct destinations, distinct destination ports, and observed byte volume. Each finding records the applied threshold, measurement, source scope, result classification, and a reproducible digest of the underlying feature. Documented optional lab policy settings and the verification steps.
- **Verification** — On Linux Python 3.12.14 with a disposable PostgreSQL 17 database, `uv run --locked --extra agent pytest` returned 63 passed and one skipped. The skip was the privileged live sensor test. Tests verified exact rule boundaries, benign empty output, repeatable finding IDs, invalid-input handling, and the ingestion-to-feature-to-finding path. The installed console command returned exactly one finding from two synthetic windows piped through stdin. [GitHub Actions](https://github.com/areebaf29/SIH-26145/actions/runs/46751711306) passed Linux, Windows, and PostgreSQL checks.
- **Architectural decisions** — Evaluate only approved exported metadata inside the enclave. Keep rules and policies versioned, require the selected aligned window duration, and retain the source feature reference with every finding. Use `needs_review` for matches.
- **Limitations** — Positive and benign rule cases used synthetic telemetry and no transmitted test packets. Real detection coverage and false-positive rates remain unmeasured. This implementation runs on demand and exports findings to a file.
- **Next steps** — Review Phase 6. Phase 7 begins with choosing and documenting representative datasets, then defining evaluation splits and recording the first model baseline.

## Phase 7 · Training and behavioural baselining · Started

- **Completed work** — Selected CICIDS2017 for the first temporal experiment and identified CSE-CIC-IDS2018 as a candidate external environment. Documented label alignment, provenance, and split rules. Added a CLI that fits a benign-traffic baseline, calibrates on validation windows, and reports a held-out confusion matrix.
- **Verification** — On Linux Python 3.12.14, `uv run --locked --extra agent pytest` returned 58 passed and eight skipped. Seven skipped cases require configured PostgreSQL, and one requires privileged live capture. Ran the installed baseline command on synthetic labeled windows and checked its reported threshold and confusion matrix.
- **Architectural decisions** — Reuse versioned feature windows. Fit the baseline on benign training counts and set the threshold on benign validation scores. Run chronological and site holdouts separately.
- **Limitations** — Public captures and labels have yet to be joined to NexGuard exports. The synthetic smoke check verifies the implementation and supplies no estimate of detection performance.
- **Next steps** — Validate the label join, run the temporal evaluation, compare against Phase 6 rules, and qualify an independent site holdout.


### Phase 7 pilot · Fixed baseline vs. Phase 6 rules

- Fitted the baseline on 131 five-minute source summaries from Monday and set its threshold of 85.06371681415929 on 352 later Monday summaries. The median scales were 14 packets, 3,955 IP bytes, one destination IP, and one destination port. Monday's designation as normal activity comes from the publisher. A third Monday block produced 19 flags across 322 benign summaries.
- Evaluated the unchanged baseline and the default Phase 6 rules on the same 1,227 labeled source summaries from two complete five-minute intervals starting at 13:00 and 13:05 UTC on 2017-07-07. Matched offline flow summaries to minute-resolution labels by bidirectional IPs and ports, protocol, and the plausible interval from the published timestamp and duration. A source summary was positive if it included an unambiguously attack-labeled conversation in either direction. A summary was benign if every contributing flow summary matched only benign labels. Excluded 13 source summaries with unresolved labels. At the flow-summary level, 46,605 matches supported the unshifted clock and 41 were unmatched. The ±4-hour checks yielded zero unambiguous matches.

| Detector | Attack summaries flagged | Attack summaries missed | Benign summaries flagged | False-positive rate | Precision |
| --- | ---: | ---: | ---: | ---: | ---: |
| Fixed baseline | 3 | 2 | 57 of 1,222 | 4.7% | 5.0% |
| Phase 6 rules | 4 | 1 | 41 of 1,222 | 3.4% | 8.9% |

- Repeated the calculation with identical results. Ran offline replay with code at `aed956e` and the [CICIDS2017 mirror pinned at `70bac62`](https://huggingface.co/datasets/bvsam/cic-ids-2017/tree/70bac6246d99cf046186a02e1cce6883e2ffe7ea). Used the first 469,762,048 bytes of Monday's capture, Friday capture bytes 4,635,423,603–4,970,967,922, and Friday morning traffic labels. Converted complete Ethernet packet blocks to classic PCAP without changing timestamps. The Friday label parquet SHA-256 is `2c00236b13a69f4b1c222b8f4a89451dc2148cb04a8cd0c45c2a87af51471774`.
- The rules performed better on this pilot slice. Five positive summaries from one capture leave detection coverage uncertain. Phase 7 remains in progress. Expand the locked evaluation to more time periods and an independent site before drawing conclusions about which detector to use.


### Phase 7 pilot · Independent IoT-23 evaluation

- Evaluated the frozen CICIDS2017 baseline and the default Phase 6 rules using four full captures from the Czech Technical University [IoT-23 v2 archive](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset-v2/). Selected scenarios 3-1, 20-1, 34-1, and 42-1 before scoring based on availability of paired PCAP and labels and manageable file sizes. This is an independent lab dataset, with no training or threshold changes.
- Ran the existing replay sensor offline and used the same five-minute features. Matched TCP and UDP flow summaries to the publisher's Zeek labels by protocol, directional IPs and ports, and timestamp within the labeled connection's lifetime, allowing 10 microseconds for timestamp rounding. Required packet evidence for that direction. An attack-labeled summary contains at least one uniquely malicious contributing flow summary, while a benign summary requires every contributing flow summary to match only benign labels. Ignored partial boundary blocks and excluded 1,158 unresolved summaries. The remaining 6,381 summaries included 2,310 attack-labeled and 4,071 benign.

| Scenario | Attack-labeled summaries | Benign summaries | Baseline catches | Baseline false alarms | Phase 6 catches | Phase 6 false alarms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 3-1 | 1,162 | 2,876 | 218 | 0 | 328 | 2 |
| 20-1 | 573 | 547 | 0 | 0 | 0 | 10 |
| 34-1 | 572 | 261 | 7 | 0 | 26 | 0 |
| 42-1 | 3 | 387 | 0 | 1 | 0 | 44 |
| Total | 2,310 | 4,071 | 225 | 1 | 354 | 56 |

- The fixed baseline had 9.7% recall, 99.6% precision, and a 0.02% false-positive rate. The Phase 6 rules had 15.3% recall, 86.3% precision, and a 1.38% false-positive rate. A repeat run matched the scores, exclusions, replay counts, and input hashes.
- These are source-window results for four lab captures. Successive windows can cover the same underlying traffic, and all unresolved summaries came from scenario 3-1. Both detectors missed most attack-labeled summaries. Phase 7 remains in progress. Use separate development captures for any model changes and reserve a fresh holdout for the next comparison.

### Phase 7 final evaluation · Complete

- **Completed work** — Trained and ranked logistic regression and a depth-four decision tree on capture-disjoint IoT-23 splits. Locked the winning logistic model on validation, then evaluated it on a later IoT-23 slice and a fresh CICIDS2017 slice from an independent lab. Archived the offline preparation and training scripts, model coefficients, and metrics in the [Phase 7 report](../dataset/phase7/README.md).
- **Verification** — Re-ran label preparation for all seven captures and reproduced the prepared splits, model coefficients, threshold, and metrics byte-for-byte. The exported model reproduced the fitted estimator's scores on both holdouts. The repository test suite returned 58 passed and eight skipped. Seven skips require PostgreSQL and one requires privileged live capture.
- **Decision** — Keep the trained candidate as a research artifact. It caught 40 of 40 attack-labeled summaries and raised one false alarm among 73 benign summaries in the later IoT-23 slice. On the independent site, it caught six of six and raised 1,423 false alarms among 1,552 benign summaries (91.7%). The frozen baseline caught the same six and raised 67 false alarms there. The rules raised 41 and caught three.
- **Limitations** — Both holdouts are slices of lab recordings. The external slice contained only six positive source summaries, and windows can share underlying connections. The validation threshold failed to transfer across labs. No model is approved for deployment.
- **Next steps** — Review Phase 7 before Phase 8. Any continuous inference evaluation should use shadow results and account for the measured cross-site false alarms.

## Phase 8 · Continuous inference · Shadow scoring started

- **Completed work** — Added a streaming shadow CLI for the Phase 6 rules, frozen Phase 7 baseline, and optional logistic candidate. It writes per-window decisions and timings, records model hashes, and aggregates confusion counts on labeled input.
- **Verification** — `uv run --locked --extra agent pytest -q` returned 60 passed and eight skipped. Seven skipped checks require PostgreSQL and one requires privileged live capture. The scorer reproduced all three detectors' Phase 7 confusion counts on 113 later IoT-23 windows and 1,558 independent CICIDS2017 windows. A separate stdin run scored the rules and baseline with the candidate disabled. Rerunning Phase 7 training with the shared predictor vector reproduced the tracked artifact and metrics byte-for-byte.
- **Timing** — On the local replay of the 1,558-window independent capture, per-detector p95 was 11.9 µs for the rules, 1.8 µs for the baseline, and 4.9 µs for the logistic candidate. These timings exclude parsing, output, queueing, and database reads.
- **Architectural decisions** — Run on feature streams inside the enclave and keep the logistic candidate opt-in for evaluation. Verify artifact shape and report its digest. Write decisions and measurements to local output.
- **Limitations** — Verified on offline labeled inputs and one stdin smoke check. A managed feature-window producer, continuous operation under site load, and controlled model promotion and rollback have yet to be demonstrated. The logistic candidate remains a research artifact.
- **Next steps** — Exercise a supervised producer-to-scorer stream, measure sustained end-to-end latency, and verify controlled configuration changes and rollback in the lab.

### Phase 8 · Supervised shadow following · Lab verified

- **Completed work** — Added a supervised PostgreSQL follower for one source scope. It scores settled five-minute windows through the shared local scorer and publishes one atomic result file per interval. The output directory binds the source, start, settle delay, and baseline artifact. A restart resumes at the first unpublished interval.
- **Verification** — Ran `uv run --locked --extra agent pytest -q` with a disposable PostgreSQL database. The suite passed 68 tests and skipped the privileged live-capture test. The follower integration check verified read refusal and restart recovery, checkpoint preservation, empty windows, candidate hash rejection, candidate activation, and rollback. A separate unbounded-process smoke test verified waiting for a settled bucket, rejection of a second writer, and graceful SIGTERM shutdown.
- **Timing** — A local PostgreSQL catch-up processed 288 consecutive five-minute intervals with 250 synthetic source windows per interval. It scored and committed 72,000 windows in 8.86 seconds (about 8,100 windows per second). The p95 through query, feature generation, scoring, serialization, and file synchronization was 46.1 ms per interval. These measurements exclude the settle delay and represent one local workload.
- **Architectural decisions** — Require the candidate SHA-256 when enabling a shadow candidate. Change it by a supervised restart at an interval boundary. Rollback removes the candidate from future results and preserves previous decisions. The worker opens no serving endpoint and uses read-only database transactions.
- **Limitations** — The lab used Linux, local PostgreSQL, and synthetic load. Late-arriving data after a committed interval requires a separate historical run. Site capacity and live network performance remain unverified. No detector promotion to production alerting was approved.
- **Next steps** — Review Phase 8 before approving Phase 9. The dashboard phase will consume stored telemetry and shadow or alert data with explicit no-data states.

## Phase 9 · SOC dashboard · Local implementation verified

- **Completed work** — Added a separately authenticated, source-scoped dashboard with receipt counts, last source receipt and freshness, recent telemetry, and detector totals from committed shadow files. Added a source receipt index migration and distinct empty and unavailable states. The production alert area shows that an alert stream has yet to be configured.
- **Verification** — The PostgreSQL-backed suite passed 69 tests and skipped privileged live capture. The dashboard test verified denied anonymous access, stored source filtering, empty telemetry, shadow scope mismatch, and isolation of a shadow read failure from telemetry. A separate loopback HTTP run served the packaged assets and read 72,000 stored synthetic receipts and 3,000 shadow scores from the Phase 8 lab run. The frontend script passed `node --check`, and the wheel included all three dashboard assets.
- **Architectural decisions** — Keep the single-source dashboard local and read-only. Preserve the distinction between source receipt freshness, shadow flags, and production alerts. Browser and API responses use a configured operator credential and disable caching.
- **Limitations** — Verification used local PostgreSQL and synthetic stored telemetry. Browser rendering has yet to be checked in this environment. The dashboard supports a configured source and operator credential. Multi-role access, incident workflows, and a production alert feed remain future work.
- **Next steps** — Review the dashboard with an authorized operator before moving to campaign correlation.

## Phase 10 · Campaign correlation · Lab implementation verified

- **Dashboard review** — Opened the Phase 9 dashboard in Chrome against the synthetic lab fixture. Verified the telemetry chart and receipt table, receipt freshness, detector totals, and the manual refresh timestamp. The fixture used a temporary local test wrapper. The separate PostgreSQL dashboard test still verifies operator authentication and source isolation.
- **Completed work** — Added an enclave-local campaign report over scoped PostgreSQL telemetry. Phase 6 rule findings with matching behavioural fingerprints and short time gaps are grouped together. Each member preserves the rule finding, original feature digest, and exact contributing event UUIDs.
- **Verification** — The disposable PostgreSQL suite returned 70 passed and one skipped. The skipped case requires privileged live capture. Synthetic input verified repeatable output, fingerprint grouping across source address changes, separation after a long gap, exact event linkage, and amendment to a new campaign and back to an existing campaign without altering the original report.
- **Architectural decisions** — Reports are operator-managed JSON revisions. A correction moves a finding while preserving its evidence and records the previous and new campaign, analyst annotation, reason, and UTC timestamp.
- **Limitations** — Groupings are investigative hypotheses. Real incident coverage, cross-source correlation, authenticated analyst identities, and a dashboard editor have yet to be verified or implemented. This phase applies corrections to local reports only.
- **Next steps** — Review the Phase 10 report workflow before Phase 11 evidence integrity.

## Phase 11 · Evidence integrity · Lab verified

- **Completed work** — Added a CLI to export campaign revisions and exact scoped PostgreSQL evidence. The exporter reconstructs each rule finding and fingerprint, then signs a SHA-256 manifest of the report and evidence with Ed25519. The verifier checks the archive and signature offline using a separately supplied trusted public key.
- **Verification** — Exported the amended Phase 10 demo report in the disposable lab. The bundle contained 96 referenced synthetic events and one amendment and verified with no database URL configured. Automated coverage checked exact event IDs, the preserved report, modified and removed evidence, and a wrong public key. The PostgreSQL-backed suite passed 70 tests and skipped privileged live capture.
- **Architectural decisions** — Use a fixed ZIP entry set, an atomic no-overwrite export, and externally supplied trust. An independently operated ledger could add witnessed timing if required. This lab implementation uses offline signing.
- **Limitations** — The lab uses file-based signing keys. Central key management, revocation, and independently witnessed timestamps remain outside this implementation.
- **Next steps** — Review Phase 11 before Phase 12 identity and organization controls.

## Phase 12 · Identity and organizations · Lab verified

- **Completed work** — Added operator-provisioned accounts with an assigned organization, site, source and role. Viewers read scoped telemetry. Exporters can download trusted, scoped Phase 11 bundles. Uploaders can run bounded offline capture summaries and retrieve their own job results. Setup and API details are in [the dashboard guide](DASHBOARD.md#phase-12-multi-user-setup-on-linux).
- **Verification** — Ran the PostgreSQL-backed `.venv/bin/pytest -q -rs` suite with a disposable database. 71 passed and one privileged live-sensor test skipped because it requires CAP_NET_RAW in an isolated network namespace. Tests covered two organizations, explicit cross-scope requests, an incorrectly filed signed bundle, owner-only job reads, view-only restrictions, oversized and malformed captures, and legacy authentication. A Chromium check exercised all three roles, processed a 97-frame synthetic PCAP and compared the downloaded bundle byte-for-byte. A worker check confirmed the seccomp filter denied opening a file and creating a socket.
- **Decisions** — Keep signing offline. Bind every web operation to a server-provisioned account scope. Keep uploaded bytes in memory and parse them in a separate resource-limited Linux process with an empty environment and an allowlist of system calls. Return only aggregate counts.
- **Limits and next step** — Single-process Linux lab with locally provisioned accounts, application-level tenant enforcement and temporary upload summaries. Review these results before Phase 13 qualification of isolation, performance, loss, recovery, retention and updates.

## Phase 13 · Qualification · Two-organization Linux lab

- **Workload and isolation** — Two concurrent uploader processes replayed the same synthetic 1,000-frame Ethernet PCAP under different source credentials. Each replay emitted 1,000 distinct flow events and skipped zero frames. Dashboard readers polled in pairs throughout delivery. Each checked every visible event ID against its own source and received HTTP 403 when requesting the other scope. Concurrent evidence requests accepted a correctly filed signed bundle and withheld an otherwise valid bundle filed under another organization. Concurrent offline upload jobs remained owner-scoped.
- **Timing, interruption and integrity** — The first 500 events per organization took 0.515 s total with 10 paired read rounds. Stopping the receiver between batches caused both full-file attempts to exit with zero acknowledgements. After restart the two complete 1,000-event files took 0.667 s total with 11 paired read rounds. These wall times include uploader process startup, PostgreSQL writes and dashboard checks. Each scope ended with exactly its 1,000 expected IDs. Previously committed receipts retained their timestamps. These measurements cover synthetic offline delivery and a controlled between-batch outage.
- **Retention** — The 33rd job evicted the oldest of 32 retained results for that user. The other user's result remained available at 3,599 seconds and expired at 3,600 using a controlled monotonic clock. A fresh result disappeared after dashboard restart. Stored telemetry and viewer restrictions survived the restart.
- **Update rehearsal** — Installed Phase 11 and ingested one synthetic event into a fresh disposable PostgreSQL database. Switched the same locked Python environment to Phase 12 and then to the qualification checkout. At each step Alembic upgraded to head and reported no pending operations. The legacy account saw the identical event and receipt after upgrade. Switching on the account registry rejected legacy credentials, preserved the viewer's scope and denied exports and uploads across the final update. Phase 13 changes qualification tests and documentation only.
- **Repeat** — Set `NEXGUARD_TEST_DATABASE_URL` to a disposable PostgreSQL database. Run `uv sync --locked --extra agent` and `uv run --locked --extra agent pytest -q -s -rs`. The cloud run passed 72 tests and skipped the privileged live sensor test. For replay timing alone select `tests/integration/test_ingestion_postgres.py -k two_organization_replay_recovery -s`. The live test runs separately in CI. This workspace refused creation of the required isolated network namespace.
- **Review boundary** — Lab evidence covers the two-source workload, temporary job retention, receiver recovery and application updates. Production traffic rates, physical one-way capture, loss before the sensor, power-loss recovery and site-specific telemetry retention remain unqualified. Review before Phase 14 deployment.

## Phase 14 · Deployment · Lab verified

- Added a locked Ubuntu 24.04 installation with systemd, separate service identities, local PostgreSQL peer authentication, monitoring and a checksum-verified fresh-host restore. The operator procedure is in [DEPLOYMENT.md](DEPLOYMENT.md).
- The [two-host rehearsal](https://github.com/areebaf29/SIH-26145/actions/runs/46982170185) passed on separate hosted Ubuntu 24.04 VMs. The destination verified all 32 expected synthetic event IDs and original receipt times, account restrictions, the source registry digest and the identical signed evidence download. Stopping intake failed the monitor and starting it restored health on both hosts. The disposable PostgreSQL suite passed 72 tests and skipped the isolated live-capture test locally. The [full deployment rehearsal](https://github.com/areebaf29/SIH-26145/actions/runs/46982528831) also restored the backup inside a local KVM guest using the pinned Ubuntu 24.04 image. The harness checked the boot-enabled units, observed a different kernel boot ID, and repeated the receipt, role, evidence and outage checks after reboot. The application CI runs the privileged loopback capture separately.
- **Decision and boundary** — Use the same locked application, Unix-socket roles and installer on hosted Linux and a private VM. CI used synthetic data and ephemeral hosts. Physical site installation, external alert delivery, remote TLS ingress, off-host backup scheduling and site recovery objectives require deployment-specific configuration. No persistent cloud resources were commissioned. Review the rehearsal before Phase 15 beta acceptance.

## Phase 7 follow-up · LightGBM classification

- Added the planned LightGBM classifier to the offline candidate comparison. Trained on the original 6,430 IoT-23 windows and ranked on 1,667 validation windows. The [report and reproduction command](../dataset/phase7/README.md#lightgbm-follow-up) document the model settings and test slices.
- Repeated expanded training and compared the booster artifact and metrics byte-for-byte. Re-ran the original two-candidate training and reproduced its archived metrics and winner artifact. Logistic regression remains first on validation recall. LightGBM's 84.0% benign false-positive rate on the previously examined external slice keeps it research-only. Evaluate on a new site before considering operational use.

## Architecture follow-up · Interactive monitoring and forensic alerts

- Implemented six scoped console views, three-second refresh, packet/byte chart scales, filterable and paginated event history, threshold evidence, and opt-in browser sound. The authenticated receiver now commits its threshold findings and their hash-linked forensic records atomically with telemetry. Independently signed checkpoints can validate the retained ledger prefix. LightGBM and logistic model output are available for shadow comparison.
- Chromium exercised page navigation, a newly ingested finding triggering the notification and Web Audio oscillator, event drilldown, chart units/range, timeline filtering and checkpoint verification on an isolated test scope. PostgreSQL tests cover duplicate deliveries, cross-scope requests, classification thresholds, evidence fingerprints and modified ledger records.
- See [the console guide](DASHBOARD.md#interactive-monitoring-console) and [peer demo instructions](../demo/README.md). Model findings remain research signals. Physical diode verification and operating-system authentication log collection require site integration.

### Verified peer capture and server demonstration

- A Windows Server 2025 HTTP client received the expected content from a disposable Linux guest. The capture retained 13 TCP packet metadata records and 794 IP bytes, including both directions. The [capture run](https://github.com/areebaf29/SIH-26145/actions/runs/47821085508) published headers only. [Replay and walkthrough](../demo/README.md).
- The demo receiver acknowledged all 13 records. The restricted-service lab policy produced one alert, the timeline returned 14 entries, and full-chain verification matched the signed checkpoint at block one. The actual incident detail verified its triggering packet fingerprint. A separate synthetic browser test observed a new incoming alert and audio oscillator after polling. All six views fit a 390-pixel mobile viewport.
- The local PostgreSQL suite passed 74 tests with one privileged live-capture skip. [CI](https://github.com/areebaf29/SIH-26145/actions/runs/47821509468) and the [clean-host install, restore and reboot rehearsal](https://github.com/areebaf29/SIH-26145/actions/runs/47821509557) passed. Playback is historical. Live alerts require incoming telemetry and an open browser for audible notification.

### Pilot follow-up · Live sensor health

- All six dashboard pages show scoped sensor status, the last heartbeat, the last live flow receipt and snapshot age. Live capture writes atomic health snapshots independently of packet arrivals. Capture continues if snapshot publication fails and records the error on stderr.
- Against a disposable UTF-8 PostgreSQL database, the full pytest suite passed 76 tests with the privileged packet-socket test skipped. The quiet-capture test exercised the live CLI loop with a simulated idle interface. A Chromium check against the dashboard and PostgreSQL verified all six pages and automatic transitions using controlled heartbeat files.
- See [live sensor setup](DASHBOARD.md#live-sensor-health). Separate-host delivery and clock synchronization require site configuration. A site pilot should verify heartbeat transport and upstream mirror visibility.

### Pilot follow-up · Notifications, audit evidence and detector evaluation

- Added an opt-in enclave webhook worker with durable progress, receiver idempotency keys, retry backoff and operator acknowledgement. The regression test ingested new sign-in evidence, returned HTTP 503 after recording a notification, restarted delivery and verified a single unique notice and a persisted acknowledgement without opening the dashboard.
- Added opt-in Windows Security and Linux SSH journal readers. The collector checkpoints acknowledged time slices. Scope-bound native references let an operator trace a timeline event to the endpoint log. Integration tests used sample native records and authenticated endpoint intake. The Linux native-query smoke test also ran in this workspace.
- Added offset five-minute windows for online aggregate rules. The PostgreSQL regression covered ten observations in one aligned window and five observations on either side of a boundary, including duplicate delivery. Each case produced one evidence block.
- Evaluated the frozen models on 301 newly exchanged benign UDP datagrams over approximately five minutes of controlled loopback traffic and 1,227 labeled host windows from the archived CICIDS2017 Friday slice. LightGBM flagged neither new benign host window; on Friday it flagged 1,039 of 1,222 benign windows and all five labeled positives. Keep it in shadow. The short intervals do not establish a site-day rate. See [measured results](../dataset/phase7/pilot-results.json) and [pilot setup](PILOT.md).
- Production acceptance still requires a configured notification destination and a continuously monitored, independently labeled pilot site. The workspace tests used a loopback webhook and retained no native user names or message text in telemetry.

### Offline upgrade · Replay benchmark and demo

- Added a paced HTTP replay benchmark with concurrent authenticated overview reads, expected alert/evidence comparisons and paginated receipt verification. Scenarios cover ordinary traffic, the recorded peer policy crossing, sign-in failures arriving late across a time boundary, and duplicate uploads. The PostgreSQL CI job runs the replay checks.
- The [benchmark run](../demo/benchmark-results.json) stored all 83 unique events and exactly two expected evidence-backed findings from 106 posts at each requested rate. Achieved approximately 20, 60 and 101 posts/s at targets of 20, 60 and 120. At the highest target, ingestion p95 was 35 ms and overview p95 was 50 ms. These are short loopback runs with a serial producer and concurrent API reader.
- Reviewed Friday false positives and evaluated a separately calibrated LightGBM cutoff on IoT-23 1-1. It removed no Friday false flags and missed 4,043 attack windows on the new holdout. [Analysis and reproduction](../dataset/phase7/README.md#offline-lightgbm-threshold-review).
- The incident view explains the threshold crossing, labels replay, and displays verified event routes and native audit references. A Chromium check opened the recorded incident and verified its historical label, rule threshold and port 80 evidence.
- Launched the [one-command demo](../demo/README.md#one-command-local-demo) with an isolated PostgreSQL database, migrations, generated login and the verified capture. The dashboard printed its address after it served the imported data. Linux and WSL are the intended launcher environments.
- Local PostgreSQL suite: 79 passed; the privileged live socket test was skipped locally. The launcher also returned an actionable error when its explicitly requested port was occupied.
