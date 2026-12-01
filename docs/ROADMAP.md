# NexGuard AI roadmap

Complete, verify, and review each approved phase before starting the next. The [progress log](PROGRESS.md) records implementation and test results.

| Phase | Scope | Review gate |
| --- | --- | --- |
| 0 | Repository audit | Inventory tracked files and confirm the existing implementation. |
| 1 | Development foundation | Install from the lockfile, start the loopback API, and pass liveness, settings, and event validation checks. Document the trust boundary and maintain the phase log. |
| 2 | Passive network sensor | Normalize an authorized capture and demonstrate sustained receive-side lab operation with health and loss reporting. Record the limits of physical isolation verification. |
| 3 | Optional endpoint agent | Verify collection, local buffering, retries, and background operation on approved Windows and Linux lab hosts. |
| 4 | Ingestion and persistence | Authenticate sources, validate events, isolate source scopes, persist idempotently, and verify migrations and restart recovery. |
| 5 | Features and behavioural fingerprints | Reproduce feature windows and demonstrate the role of non-IP signals in stable behavioural matching. |
| 6 | Rule-based detection | Produce explainable findings with source evidence and verify outcomes on authorized lab and benign samples. |
| 7 | Training and baselining | Document datasets and evaluate ranked candidates on time- and site-aware splits. Declare data and model limitations. |
| 8 | Continuous inference | Measure inference latency, shadow-score changes, and demonstrate controlled model promotion and rollback. |
| 9 | SOC dashboard | Read actual stored events and alerts, and show source health and explicit no-data states. |
| 10 | Campaign correlation | Trace groupings back to source events and give analysts a way to amend incorrect groupings. |
| 11 | Evidence integrity | Verify signed manifests independently and detect modifications. Evaluate optional ledger anchoring against deployment requirements. |
| 12 | Identity and organizations | Verify roles, organization isolation, export controls, and protected upload jobs. |
| 13 | Qualification | Exercise isolation, performance, loss, recovery, retention, and updates under representative conditions. |
| 14 | Deployment | Demonstrate reproducible on-premises and approved cloud deployments with monitoring, backup, and restore. |
| 15 | Beta and scale | Meet agreed acceptance targets before public access. Validate multi-site and multi-tenant operations. |

The first integrated lab milestone spans the passive sensor, endpoint agent, ingestion, features, and rules. Its result is a persisted lab observation and explainable finding from real authorized telemetry. A minimal readout can demonstrate this milestone before the full SOC dashboard.
