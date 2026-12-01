# NexGuard AI architecture

NexGuard AI is a defensive monitoring system for SIH26145. The implemented foundation includes a versioned telemetry contract, a loopback API, an offline Ethernet PCAP reader, a Linux passive sensor, an optional endpoint agent, authenticated PostgreSQL ingestion, read-only network feature extraction, and on-demand rule evaluation.

## Trust boundaries

```text
Strict SIH monitoring
  Protected IT/OT traffic → passive copy → one-way link → receive-side sensor → enclave

Optional endpoint monitoring
  Approved Windows/Linux host → authenticated endpoint intake → approved analysis zone

Analyst access
  Analyst network → authorized API → stored findings and evidence
```

- A traffic mirror selects and copies traffic. Site-accepted hardware or a verified receive-only optical design enforces direction. In the strict mode, the enclave has no path to send traffic, control commands, or updates into protected IT/OT. Verify physical isolation and system interfaces at the site, including management, shared infrastructure, and failover paths.
- The passive collector observes authorized metadata. Keep probing, decryption, and packet injection outside its design. Treat receive-side parsing as an untrusted-input boundary. Linux live capture requires scoped `CAP_NET_RAW` and a site-configured receive interface.
- The optional endpoint service has its own enrollment, buffering, health, and authenticated intake. For endpoints inside a protected zone, keep management on the source side and pass approved telemetry through the one-way export. Enclave services cannot manage those endpoints.
- A future PCAP upload feature runs in an isolated worker with bounded resources, tenant-scoped artifacts, and retention limits. Replay events carry separate provenance and stay distinguishable from live traffic.

## Phase 1 telemetry contract

`src/nexguard/events.py` defines the version `"1"` JSON envelope. Every observation carries a producer-assigned event UUID, organization UUID, site UUID, source UUID, and an offset-aware timestamp normalized to UTC. Producers must preserve event IDs on retry. Ingestion authenticates producers, binds their identities to allowed scope and origin, assigns receive time, and persists events idempotently. Envelope labels describe provenance and carry no authorization on their own.

| Event type | Allowed origins | Data |
| --- | --- | --- |
| `network_flow` | `passive_sensor`, `pcap_replay` | Observed IPv4 or IPv6 source and destination, IP protocol number, optional transport ports, packet count, and byte count. Addresses use JSON strings. |
| `endpoint_metrics` | `endpoint_agent` | CPU and memory percentages and uptime in whole seconds. |

Flow addresses follow the observed packet direction. The passive sensor conventions below define how it summarizes frames. The contract accepts a narrow set of metadata fields and rejects unknown fields, invalid values, and timestamps with no explicit timezone. Network payload bytes are outside this contract.

## Phase 2 passive sensor

- Live capture opens one Linux packet socket on the explicitly selected interface, ignores locally outgoing frames, and reads a bounded header snapshot. The process has no packet send or interface reconfiguration path. The physical link and host topology enforce strict site isolation.
- Replay accepts classic Ethernet PCAP with microsecond or nanosecond timestamps. The sensor streams records from an immutable capture and derives repeatable event IDs from the capture digest, scope, aggregation settings, and output order. Live event IDs are independently generated.
- Directional keys contain source and destination addresses, IP protocol, and available TCP or UDP ports. Supported inputs include IPv4, IPv6, and Ethernet frames with up to two VLAN tags. Ports are unavailable for fragmented traffic and may be unavailable from a short snapshot. VLAN IDs are outside the v1 event key, so use separate source scopes for feeds with overlapping traffic identities.
- By default, records aggregate into five-second UTC windows with up to 4,096 distinct keys buffered. Reaching the limit flushes the buffer without discarding its counts. Out-of-order timestamps can split a window into multiple summaries. `observed_at` is the earliest observation in a summary. Replay uses capture time, rounded down to microseconds, and live mode uses receive time at the process. The byte total sums IP-layer lengths and excludes Ethernet headers, tags, and padding.
- Standard output carries metadata only. Periodic live health reports on stderr contain cumulative frame, skip, event, capacity flush, and Linux socket packet/drop counts. Socket drops measure losses at this socket and cannot account for loss before the socket, including mirror-port or NIC loss. Replay has no live loss metrics.
- Live stops cleanly on SIGINT, SIGTERM, or a configured time limit and flushes remaining records. Output is synchronous and has no durable queue. Slow downstream consumers can cause socket drops, and a process crash can lose the in-memory window.

## Phase 3 optional endpoint agent

- The agent runs unprivileged and collects aggregate CPU percentage, memory percentage, and uptime from the local Windows or Linux OS. It samples every five seconds by default and never queries process lists, security logs, or network packets. The first sample follows a CPU measurement interval.
- Every sample is a version-1 `endpoint_metrics` event with a UTC timestamp and UUID. The SQLite spool is scoped to the configured organization, site, and source. It records the receiver URL on first use and prevents later rerouting of the same spool. Use one agent per spool and protect the state directory with host OS permissions.
- Spooling usually precedes immediate delivery when due. A full queue preserves its existing rows and counts newer skipped samples. Health reports on stderr expose queue depth, oldest queued age, full-queue skips, and acknowledgements. The queue survives process restart, while health counters are per process.
- Outbound delivery is optional and uses `POST` with `{"events": [...]}` and a bearer token supplied via the environment. HTTPS uses certificate verification and the platform trust store. Literal loopback HTTP is available for lab tests. Redirects and environment proxies are disabled. The agent opens no listener.
- HTTP 200 or 204 acknowledges the whole batch after the receiver has persisted it. All other outcomes retain the events for retry, with delays from two to sixty seconds. Delivery is at least once. The Phase 4 receiver authenticates the token, binds the source scope, and makes event IDs idempotent. A synchronous request can delay the next sample if the receiver is slow. The client sets a three-second socket timeout.
- The API exposes liveness by default. Configured deployments expose the authenticated receiver. Managed credential issuance, OS service packaging, and source-side export arrangements for protected environments remain future work.

## Phase 4 authenticated ingestion

- `POST /v1/telemetry/endpoint` accepts endpoint metrics. `POST /v1/telemetry/passive` accepts live sensor or replay flow events. Use the passive uploader with a completed JSONL file on the receive side only. The endpoint path belongs to the approved endpoint network.
- Each source credential holds a SHA-256 digest of a high-entropy bearer token and authorizes one organization, site, source, and origin. Use distinct credentials for live capture and replay. The operator provisions and rotates the server registry, and the API reads it at startup. It checks all records before writing and does not echo raw payloads in validation errors.
- Each JSON request is bounded to 200 events and 256 KiB. A PostgreSQL transaction accepts the whole batch or rolls it back. The primary key is organization, site, source, and event UUID. Repeating an identical event returns HTTP 204 without adding a row or rewriting its receive time. Reusing an ID with different contents returns HTTP 409. Temporary database failures return HTTP 503 so the producers can retain or resend events.
- The database stores indexed scope and timestamps plus the validated event as JSONB. PostgreSQL assigns `received_at` and keeps it separate from the producer's `observed_at`. Alembic owns schema migrations. Phase 4 provides producer write authorization. Analyst reads and database row-level tenant security remain future work.

## Phase 5 network features

- The enclave exporter reads one organization, site, source, and origin over an aligned UTC interval. A PostgreSQL index serves this ordered read. The exporter streams the result and holds one feature window at a time, with a fixed limit on the number of input records.
- Windows group directional records by observed source IP. The aggregate exposes counts and scope for later rules and model training. Fingerprints hash a versioned descriptor that excludes literal IP addresses, scopes, and timestamps. This allows equal descriptors across IP changes while keeping observed addresses available for analyst context. The hash represents a pattern and provides no proof of identity.
- Phase 5 writes JSON Lines on demand and does not add a new API surface. Keep network feature exports and PostgreSQL access inside the enclave. See the [feature runbook](FEATURES.md) for window semantics and output interpretation.

## Phase 6 rule-based findings

- The enclave evaluates rule policies over exported feature windows. A window must use the policy's aligned duration. Inputs are bounded and invalid counts or scope metadata produce a command error.
- Rules compare distinct destinations, destination ports, and observed source byte totals against inclusive thresholds. Each JSONL finding includes the applied threshold, measured value, versioned rule ID, and a content digest of the feature record. Findings preserve organization, site, source, origin, and window timestamps. Reviewable labels leave incident confirmation to analysts.
- Evaluation is reproducible and uses local feature files or stdin. Findings remain in an operator-managed export. Continuous execution, finding storage, and analyst workflows belong to later phases.

## Planned service boundaries

- Keep the modular Python service and separate collector entry points. Carry organization, site, and source through downstream reads and authorization policies.
- Separate normalization, feature extraction, and detection in code. Start with deterministic rules and add locally running models once features are reproducible and evaluation data is available. Label observations and anomalies distinctly from analyst-confirmed incidents. Require reviewed model promotion and rollback.
- Build analyst views from persisted findings. Correlation should record the events and reasons behind each grouping. Evidence services should hash stable artifacts, sign manifests, and verify them independently. Evaluate external digest anchoring only when justified by the deployment.
- Add a durable broker, deeper analytics storage, and high availability when volume, recovery needs, or multiple consumers justify them. Assess queue depth, observed loss, event-to-alert delay, and failure recovery during the pilot.
