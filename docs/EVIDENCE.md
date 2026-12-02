# Phase 11 evidence integrity

Export an existing Phase 10 campaign report or amended revision. The exporter
reads the exact event IDs from PostgreSQL within the report's source scope and
time range. It checks that those events reproduce each rule finding and its
feature fingerprint. The bundle contains the original report bytes, including
amendments, and the contributing telemetry with database receipt timestamps.

## Create a lab signing key

```sh
umask 077
mkdir -p .nexguard/keys
openssl genpkey -algorithm Ed25519 -out .nexguard/keys/evidence-private.pem
openssl pkey -in .nexguard/keys/evidence-private.pem -pubout \
  -out .nexguard/keys/evidence-public.pem
```

Keep the private key outside shared folders, repositories, and bundles.
Give the verifier the public key over a trusted channel. Use a dedicated key
for evidence signing. The CLI reads an unencrypted PEM private key, so protect
the file with local access controls. Run key creation once per lab key.

## Export and verify

With `NEXGUARD_DATABASE_URL` set and your campaign report available:

```sh
uv run --locked nexguard-evidence export .nexguard/campaigns.json \
  --private-key .nexguard/keys/evidence-private.pem \
  --output .nexguard/campaign-evidence.zip
```

Use a fresh output filename. The exporter publishes the completed ZIP atomically
on a local filesystem supporting hard links. An incomplete export does not
replace an existing bundle.

On the verifying machine, copy the ZIP and use the separately trusted public
key. No database connection is needed for verification.

```sh
uv run --locked nexguard-evidence verify .nexguard/campaign-evidence.zip \
  --public-key .nexguard/keys/evidence-public.pem
```

Success means the Ed25519 signature and file SHA-256 digests match. Altered,
missing, duplicate, and unexpected entries cause verification to fail. The
bundle contains telemetry metadata and can include source addresses. Keep it
within the investigation's access boundary.

The signed creation time is the exporter's assertion. This workflow establishes
integrity from signing and depends on protection of the trusted signing key.
A ledger anchor could provide an independently witnessed timestamp if a
deployment needs one, at the cost of an additional external system and an
audience and retention decision. The current workflow uses offline signatures
and requires no ledger connection.
