# NexGuard AI architecture

NexGuard AI is a defensive monitoring system for SIH26145. Phase 1 implements a versioned telemetry contract and a loopback development API with a liveness check. Collection, ingestion, persistence, and detection start in later phases.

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
- The passive collector observes authorized metadata. Keep probing, decryption, and packet injection outside its design. Treat receive-side parsing as an untrusted-input boundary. Capture interface setup and service privileges belong to Phase 2.
- The optional endpoint service has its own enrollment, buffering, health, and authenticated intake. For endpoints inside a protected zone, keep management on the source side and pass approved telemetry through the one-way export. Enclave services cannot manage those endpoints.
- A future PCAP upload feature runs in an isolated worker with bounded resources, tenant-scoped artifacts, and retention limits. Replay events carry separate provenance and stay distinguishable from live traffic.

## Phase 1 telemetry contract

`src/nexguard/events.py` defines the version `"1"` JSON envelope. Every observation carries a producer-assigned event UUID, organization UUID, site UUID, source UUID, and an offset-aware timestamp normalized to UTC. Producers must preserve event IDs on retry. Phase 4 ingestion will authenticate producers, bind their identities to allowed scope, assign receive time, and handle idempotent persistence. Envelope labels describe provenance and carry no authorization on their own.

| Event type | Allowed origins | Data |
| --- | --- | --- |
| `network_flow` | `passive_sensor`, `pcap_replay` | Observed IPv4 or IPv6 source and destination, IP protocol number, optional transport ports, packet count, and byte count. Addresses use JSON strings. |
| `endpoint_metrics` | `endpoint_agent` | CPU and memory percentages and uptime in whole seconds. |

Flow addresses follow the observed packet direction. Capture window and byte-counting conventions need to be defined when Phase 2 implements the producer. The contract accepts a narrow set of metadata fields and rejects unknown fields, invalid values, and timestamps with no explicit timezone. Network payload bytes are outside this contract.

## Planned service boundaries

- Start with a modular Python service and separate collector entry points. Phase 4 adds PostgreSQL and Alembic migrations. Carry organization, site, and source into storage and authorization policies.
- Separate normalization, feature extraction, and detection in code. Start with deterministic rules and add locally running models once features are reproducible and evaluation data is available. Label observations and anomalies distinctly from analyst-confirmed incidents. Require reviewed model promotion and rollback.
- Build analyst views from persisted findings. Correlation should record the events and reasons behind each grouping. Evidence services should hash stable artifacts, sign manifests, and verify them independently. Evaluate external digest anchoring only when justified by the deployment.
- Add a durable broker, deeper analytics storage, and high availability when volume, recovery needs, or multiple consumers justify them. Assess queue depth, observed loss, event-to-alert delay, and failure recovery during the pilot.
