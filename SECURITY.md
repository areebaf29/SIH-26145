# Security policy

NexGuard AI monitors authorized systems and data. Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/areebaf29/SIH-26145/security/advisories/new) if enabled, or contact a repository maintainer privately if the link is unavailable. Share the affected revision, impact, and reproduction details with sensitive material redacted.

## Development and deployment boundaries

- Preserve the physical one-way boundary for strict SIH monitoring. Use receive-side observation, with no return route or management channel into protected production. Verify deployed hardware and topology separately from software tests.
- Use authorized telemetry and collect only the fields required for the monitoring purpose. Keep credentials, production packet captures, telemetry, and sensitive evidence out of version control and CI logs.
- Keep optional endpoint enrollment and telemetry transport separate from passive capture. Authenticate producers before treating organization, site, or source identifiers as trusted.
- Treat captures, telemetry, and future upload formats as untrusted. Bound parsing, queues, and storage. Keep evidence and supporting audit history within the approved security boundary.
- The Phase 1 API is for local development. Deploy to shared or public networks only after transport, authentication, authorization, and operational controls have been reviewed and validated.
