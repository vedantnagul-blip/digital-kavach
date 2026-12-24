# Phase 5 feed ingestion integration

## Integrated flow

`scripts/collect_data.py` collects PhishTank, URLhaus and OpenPhish results,
then sends only successful, non-empty feeds through
`datasets.threat_intel_ingestion.ingest_publisher_feed`. Accepted records are
upserted into `threat_indicators` through `Repository.bulk_threat_indicators`.
The collection report includes a per-feed ingestion result and row-level
validation errors. A disabled, failed or empty feed does not trigger a database
write and does not delete existing indicators.

The staged database builder in `scripts/update_intelligence.py` applies the
same adapter to its processed PhishTank and OpenPhish snapshots and to a
previously collected URLhaus raw CSV, when present.

## Publisher-specific semantics

| Publisher | Stored category | Publisher status | Canonical status |
|---|---|---|---|
| PhishTank | `verified_phishing` | `community_verified` | `verified` |
| URLhaus | `malware_urls` | `feed_reported` | `publisher_listed` |
| OpenPhish | `suspicious_unverified` | `unverified_automated` | `unverified` |

OpenPhish is never upgraded to verified phishing. URLhaus remains malware
evidence and is never relabelled as phishing. URL evidence remains scoped to
the exact URL; no feed URL is promoted to a domain-wide verdict. Different
categories for the same URL receive separate database IDs.

## Safety and licensing

- Existing feed collectors retain their API-key and opt-in requirements.
- URLhaus remains disabled unless its authentication key and permitted-use
  confirmation are configured.
- OpenPhish remains disabled unless the non-commercial opt-in is enabled.
- A malformed or category/status-mismatched batch is rejected by the quality
  gate. It does not replace or delete previously stored indicators.
- The ingestion layer is offline after collection; scanning remains offline.

## Verification boundary

Automated tests cover publisher mapping, evidence separation, invalid
publisher metadata and repository handoff. CI verifies the deterministic test
suite on Windows and Ubuntu with Python 3.11 and 3.12. Live publisher collection
is intentionally not required in CI because it depends on network access,
publisher availability, credentials and licence eligibility. A successful CI
run therefore verifies the adapter and database path, not the current
availability or completeness of any live feed.
