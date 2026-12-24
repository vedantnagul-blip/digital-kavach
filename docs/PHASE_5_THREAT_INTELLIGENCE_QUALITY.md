# Phase 5 — Threat Intelligence and Dataset Quality

## Objective
Add a deterministic quality boundary between parsed public-feed records and
the local threat-intelligence store. Feed adapters remain responsible for
publisher terms, credentials, rate limits and collection schedules.

## Implemented controls
- Require an explicit URL/domain indicator type and a compatible evidence category.
- Keep URL evidence URL-scoped; URL records cannot be promoted to domain verdicts.
- Normalize HTTP(S) URLs while preserving path and query; reject malformed URLs and credentials.
- Normalize explicit domain indicators to their registered domain and reject URL paths, ports and malformed hostnames.
- Require timezone-aware ISO-8601 timestamps and mark records expired at or before the supplied current time.
- Deduplicate only identical type/value pairs; preserve source provenance and strongest confidence.
- Reject empty feeds and batches exceeding the configured invalid-record fraction.
- Provide a replacement guard against empty or unexpectedly collapsed feed snapshots.

## Usage
Feed adapters can pass parsed records to `normalize_publisher_feed(feed_name, records)`.
The adapter maps each publisher's status to a canonical status without
upgrading automated feeds. `ingest_publisher_feed` quality-gates the batch and
upserts accepted records through the database repository. Disabled, failed or
empty feeds do not issue a write. The generic `normalize_feed` and
`feed_replacement_allowed` helpers remain available for other feed integrations.

## Boundaries
- Publisher-aware adapters are integrated into `scripts/collect_data.py` and the staged database update path in `scripts/update_intelligence.py`; see `PHASE_5_FEED_INGESTION.md`.
- Publisher verification meanings are source-specific. Automated listings must not be represented as human-verified.
- Popularity lists, government advisories, malware URLs and phishing URLs remain distinct evidence classes.
- A domain appearing in a URL feed does not establish that every path or subdomain is malicious.
- Expired indicators must not be treated as current verified evidence.
- Respect each publisher's licence, permitted use, API key and rate limits. Do not redistribute raw feeds without checking terms.
- Absence from a feed is not evidence of safety.

## Validation
Run `python -m pytest -q tests/test_phase5_threat_intel_quality.py tests/test_phase5_threat_intel_ingestion.py` and then `python -m pytest -q tests` with dependencies installed. CI must pass on Windows and Ubuntu with Python 3.11 and 3.12. Live publisher collection is not required in CI.
