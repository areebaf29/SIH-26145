# Monitoring pilot

## Server-side notifications

The worker reads one source's immutable alert ledger in height order, including existing findings on first start. High and critical findings are forwarded to an operator-provisioned notification relay inside the monitoring enclave. No browser session is required. A relay must accept authenticated JSON POST requests, durably deduplicate the supplied `Idempotency-Key` (the block hash), and return 2xx only after accepting the notification. Configure that relay's human recipient independently. Data sent includes the scope, subject address, severity, finding title, detection time, and block reference.

On a fresh systemd install, create root-owned mode-0600 `/etc/nexguard/notify.env` with `ORGANIZATION_ID`, `SITE_ID`, `SOURCE_ID`, `NOTIFY_URL` and `NEXGUARD_NOTIFY_TOKEN`. Use a trusted HTTPS destination. Start with `systemctl enable --now nexguard-notify.service`. The worker uses its own OS and database identity with read-only access to alert blocks. The unit is optional. On an existing installation, provision the nxnotify OS and PostgreSQL roles and grants from `deploy/install` before enabling it.

Inspect or acknowledge delivered notifications on the worker host:

```sh
sudo -u nxnotify /opt/nexguard/current/.venv/bin/python -m nexguard.notify --state /var/lib/nexguard-notify/state.db pending
sudo -u nxnotify /opt/nexguard/current/.venv/bin/python -m nexguard.notify --state /var/lib/nexguard-notify/state.db ack BLOCK_HASH
```

Delivery and human acknowledgement are separate. Failure retries use bounded exponential backoff and keep the original block identity after restart. Blocked delivery delays later notices on that route. The deployment backup includes a consistent SQLite delivery checkpoint. Restore the relay configuration through your credential-management process and enable the worker after recovery.

## Endpoint sign-in evidence

Run the opt-in collector on each approved endpoint under an account with access to its local audit log. Windows needs failed-logon auditing enabled and Security channel read access. Linux needs readable journald SSH service records. Use a distinct registered endpoint source identity per host. Set `NEXGUARD_AGENT_TOKEN` to that source's endpoint-ingestion credential. Set the local destination IP to the address by which operators identify that host.

```sh
python -m nexguard.agent.signins --platform linux --organization-id ORG_UUID --site-id SITE_UUID --source-id ENDPOINT_UUID --destination-ip HOST_IP --receiver https://receiver.example/v1/telemetry/endpoint --state signins.sqlite --start 2026-12-01T00:00:00Z
```

On Windows use the same command with `--platform windows`. Set the first start time to the beginning of the authorized collection interval. Use `--once` for a bounded catch-up. The saved cursor resumes subsequent runs. Keep one private state file per collector and retain source logs longer than the expected outage. The Linux collector reads SSH failure messages. The Windows collector reads Security event 4625 with a remote IP. Both forward source and configured destination addresses, native record reference, audit source and observation time. Usernames and raw log messages stay on the host. Reprocessing the same native entry generates the same event ID. Open a failed authentication on the Event timeline to see its audit reference.

## Five-minute boundary coverage

The online receiver also checks five-minute windows offset by two minutes and thirty seconds for aggregate thresholds. Offset checks require contributions from both halves and both halves must be below threshold individually. An overlapping finding for the same scope, origin, category and subject is suppressed after the first crossing. Evidence retains the actual window bounds. Single-event service-access policies and offline aligned feature windows keep their original behavior. Two grids improve boundary coverage but are not a continuously sliding window.

## Frozen-model evaluation

Export a single sensor's independently labeled five-minute host feature windows in Phase 7 JSONL format. Supply the continuously observed UTC interval and record the label source. Exclude collection outages from coverage by evaluating separate uninterrupted intervals. Verify label completeness before interpreting a daily false-flag rate. A false flag here means one benign host window marked by a detector; rates count these windows before incident grouping.

```sh
uv run --locked --with lightgbm==4.6.0 python -m nexguard.pilot labeled.jsonl --models dataset/phase7 --start 2026-12-01T00:00:00Z --end 2026-12-02T00:00:00Z --provenance "Site and independent label method"
```

The report compares the frozen rules, baseline, logistic regression, and LightGBM on identical labeled observations. It records the model fingerprints and confusion counts. Coverage under 24 hours produces no daily rate. The shadow models do not trigger operator notifications.
