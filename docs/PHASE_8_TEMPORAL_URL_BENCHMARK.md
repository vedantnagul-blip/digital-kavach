# Phase 8 — independent time-separated URL benchmark

The CSV template at data/validation/url_temporal_validation_template.csv is intentionally empty. Never fill it with generated examples and call them independent evidence.

## Required record fields

- url: full absolute HTTP(S) URL, not only a root domain.
- label: phishing or benign.
- observed_at_utc: source observation/first-seen time in UTC, not the date a feed was downloaded.
- source, source_snapshot_id, source_snapshot_sha256, source_revision, source_record_id: immutable source provenance. The snapshot hash must be a 64-character hexadecimal SHA-256 and must remain identical for a given source + snapshot ID.
- label_method: verified_threat_feed or independent_manual_verification for phishing; independent_manual_verification for benign.
- reviewer_id and review_status: human reviewer and approved status.
- split: train, validation or test.

Benign URLs must be independently verified, not inferred from Tranco popularity, allowlists or the absence of a threat-feed hit. Preserve immutable source snapshots and verify their SHA-256 hashes before review. The audit uses the bundled Public Suffix List and does not need network access.

## Time split

Choose and record cutoffs before looking at model results. Training observations must precede validation_from; validation observations must fall between validation_from and test_from; test observations must be at or after test_from. Keep exact canonical URLs and registrable domains disjoint across all three splits.

## Audit command

Install the repository requirements, then run:

```powershell
python scripts/audit_url_temporal_validation.py data/validation/reviewed_url_temporal.csv --validation-from 2026-09-01T00:00:00Z --test-from 2026-10-01T00:00:00Z --min-per-class 30 --output data/reports/url_temporal_audit.json
```

The dates above are examples only. Select cutoffs based on the actual immutable snapshots. A clean audit returns candidate_for_manual_signoff, not a benchmark approval. Reviewers must still verify source independence, licensing, labels, representativeness and any remaining campaign overlap. Only after sign-off should the frozen test set be evaluated once.


## GitHub Actions gate

The manual workflow `.github/workflows/temporal-url-benchmark.yml` runs the same fail-closed audit on a reviewed CSV committed to the repository. Dispatch it from the Actions tab and supply the dataset path plus UTC validation/test cutoffs selected before examining model results. The default dataset path is `data/validation/reviewed_url_temporal.csv`.

A successful workflow means only `candidate_for_manual_signoff`: the dataset passed schema, provenance, time-window, exact-URL, registrable-domain and duplicate-record checks. It is **not** approval to report model accuracy. Human sign-off for source independence, label correctness, licensing, representativeness and campaign overlap remains mandatory. The template stays empty until genuine independent records are available.
