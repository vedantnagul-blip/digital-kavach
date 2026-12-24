# 10 - SQLite schema, provenance and safe update architecture

## Tables (SQLAlchemy 2.x, SQLite; connection layer is modular)

| Table | Rows at report time | Purpose |
|---|---:|---|
| `datasets` | 5 | Source registry, licence, checksum, collection timestamp |
| `dataset_records` | 5,000 | Bounded sample of labelled training records with split/origin |
| `threat_indicators` | 42,091 | All feed indicators; category separates verified / malware / unverified |
| `verified_domains` | 18 | Curated official domains + Tranco supporting rank |
| `phishing_urls` | 41,793 | Community-verified active phishing URLs |
| `malware_urls` | 0 | Malware-distribution URLs (empty: URLhaus disabled) |
| `brand_domains` | 18 | Official brand-to-domain mappings |
| `scam_patterns` | 20 | Behavioural Indian scam patterns (JSON payload) |
| `scam_messages` | 152 | Labelled messages; synthetic rows marked |
| `model_versions` | 3 | Algorithm, feature set, metrics, artifact path |
| `prediction_logs` | 0 | Verdict/score/indicators only; no raw user text stored |
| `update_history` | 4 | Source, version, status, count, hash, error |

## Provenance on every record

`id`, `source`, `confidence`, `verification_status`, `created_at`, `last_verified_at`, `expires_at`, `version`.

## Safe update mechanism (build-new-then-swap)

1. Validate all source files: required columns, non-empty, parseable CSV, label domain {0,1}, category separation, SHA-256, knowledge-base JSON integrity and duplicate pattern IDs.
2. Reject a version that is not newer than the applied version.
3. Build a **complete new database** in a staging area (fast temp filesystem).
4. Run integrity checks on the staged DB (minimum row counts per critical table).
5. Only then copy the finished DB over the live database in one operation.
6. On any failure: the previous working database is untouched; the failure is logged.

Offline scanning never requires network access or a successful update. `ThreatIndex` reads SQLite plus cached raw files and degrades gracefully if the DB is missing or corrupt.

## Evidence classes (never merged)

- `verified_phishing` (PhishTank, community verified)
- `malware_urls` (URLhaus, malware only)
- `suspicious_unverified` (OpenPhish automated community feed)
- `popularity_baseline` (Tranco - popularity is not safety)
- `government_advisory` (narrative references, not labelled records)

## Last executed update

- version: 20261214.7
- status: success
- build seconds: 3.4
- database bytes: 48336896
