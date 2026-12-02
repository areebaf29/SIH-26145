# Phase 10 campaign correlation

Build a local report from the same stored flow telemetry used by the feature
exporter. The command reads one organization, site, source, and telemetry
origin through a read-only PostgreSQL transaction. Use a five-minute-aligned
UTC range of at most 24 hours and a database role authorized for the selected
source. Shorten the range if evidence references exceed the report limit.

```sh
uv run --locked nexguard-campaigns build \
  --organization-id ORGANIZATION_UUID --site-id SITE_UUID --source-id SOURCE_UUID \
  --origin passive_sensor --start START_UTC --end END_UTC > campaigns.json
```

A group begins with a Phase 6 rule finding. The default grouping joins findings
with the same rule and behavioural fingerprint when the gap from the previous
matching window is at most 30 minutes. The IP-independent fingerprint can
group windows whose observed source address changed. Groups represent
investigation leads and can contain coincidentally similar traffic.

Every member stores its original rule finding, feature digest, fingerprint
digest, and the exact contributing event IDs from PostgreSQL. The finding
carries the organization, site, source, origin, and observation interval. Use
the full source scope and event ID to locate a stored event. The report can
contain sensitive addresses and event references. Keep it inside the enclave.

To move a finding into an existing campaign, pass the campaign ID to `--to`.
Pass `new` to place the finding in its own group. Write the result to a
different path so the original report is available for review.

```sh
uv run --locked nexguard-campaigns amend campaigns.json \
  --finding FINDING_ID --to new \
  --analyst OPERATOR_NAME --reason "Independent activity after review" > campaigns-v2.json
```

Amendments preserve the finding and its evidence, retain empty campaign IDs,
and record the old and new group, operator-supplied name, reason, and UTC time.
The name is an operator annotation. Keep reports and revisions under the
local access controls for the investigation. This workflow uses local files
and does not change telemetry or dashboard state.
