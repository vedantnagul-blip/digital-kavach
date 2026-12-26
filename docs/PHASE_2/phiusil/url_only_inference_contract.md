# URL-only inference contract

## Current status: BLOCKED / DISABLED

The acquired PhiUSIIL snapshot contains 56 columns. The 22 lexical/host columns are candidates only; no feature is independently approved. The production allowlist remains empty and `production_enabled=false`.

No model-facing PhiUSIIL feature extractor is exposed in this phase. The validator `validate_feature_columns` rejects all requests while the allowlist is disabled. If later enabled, it requires an exact approved feature list and exact feature order, rejects duplicates, target/identifier fields and unapproved columns, and requires reviewer and snapshot bindings.

## Input and dependency contract for any future extractor

A future implementation must accept exactly one submitted URL string, normalize it deterministically, derive only approved URL-string features, and make no DNS, HTTP, TLS, browser, HTML/DOM or third-party API calls. It must reject malformed URLs and malformed schemas without partial output.

## Evidence currently available

- Snapshot-backed feature inventory generator: `scripts/phase2_phiusil_inventory.py`.
- Fail-closed feature gate: `scripts/phase2_governance.py`.
- Contract tests: `tests/test_phase2_url_only_parity.py`.
- Empty production allowlist: `docs/PHASE_2/phiusil/url_only_feature_allowlist.json`.

## Not yet demonstrated

- Independent approval of any feature.
- Publisher-verified collection formula for each candidate.
- Actual extractor output parity against source training columns.
- A model-training schema, since Phase 3 training is prohibited in this phase.

Therefore this document does not claim URL-only inference parity PASS. The correct result is **BLOCKED** until the exact features are independently approved and a deterministic offline extractor is implemented and tested.
