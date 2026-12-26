# Phase 2 — Dataset research, acquisition governance and quality validation

**Research cut-off:** 2026-12-26  
**Base:** `main` at `ac933fd245c97dee933a2dae4450a703a51e5ff6`  
**Work branch:** `phase2/dataset-governance-2026-12-26`  
**Status:** IN PROGRESS — governance foundation only; dataset acceptance is not yet granted.

## Purpose

Create a lawful, reproducible, leakage-resistant dataset foundation for Digital Kavach. Phase 2 is not model training. A source being public, downloadable, indexed, or described in a paper does not automatically authorize collection, retention, redistribution, commercial use, or model training.

## Existing implementation found on main

The repository already contains substantial dataset-related code and reports:

- `datasets/registry.py`: source metadata registry.
- `datasets/downloaders.py`: bounded HTTP download helper with SHA-256.
- `datasets/preprocessing.py`: deterministic text/URL normalization and eTLD+1 extraction.
- `datasets/deduplication.py`: exact deduplication and conflicting-label group removal.
- `datasets/validators.py` and `scripts/audit_datasets.py`: CSV validation and dataset audit.
- `scripts/collect_data.py`, `scripts/clean_data.py`: collection and cleaning workflows.
- `tests/test_dataset_audit.py`, `tests/test_training_splits.py`, `tests/test_training_provenance.py`: partial quality, split and provenance tests.
- `reports/02_dataset_comparison.md`: earlier source review dated 2026-12-14.

The tracked `data/raw/`, `data/processed/`, and `data/external/` folders on the audited main tree contain placeholders only. Historical reports are not substitutes for raw bytes or verifiable manifests. Three synthetic Indian-message CSVs are tracked; they are not real-world evidence.

## Phase 2 deliverables in this branch

1. `SOURCE_CATALOG_AND_LICENCE_REVIEW_2026-12-26.md` — current source-by-source research and disposition.
2. `ACQUISITION_AND_PROVENANCE_POLICY.md` — source approval, immutable snapshot, hash, row provenance and retention rules.
3. `DATASET_QUALITY_AND_LEAKAGE_PROTOCOL.md` — measurable checks and split protocol.
4. `HUMAN_REVIEW_GUIDELINES.md` — independent review and adjudication.
5. `PROTECTED_TEST_SET_POLICY.md` — isolation and release controls.
6. `schemas/acquisition_manifest.schema.json` and `schemas/row_provenance.schema.json` — machine-readable contracts.
7. `templates/acquisition_manifest.template.json` — empty manifest template; it is not evidence of an acquisition.

## Non-negotiable boundaries

- Do not download any source marked QUARANTINE, CONDITIONAL, or REFERENCE_ONLY.
- Do not treat spam as synonymous with fraud, a threat-feed absence as safe, or a public advisory as a labelled example.
- Do not put raw third-party corpora, private messages, PII, credentials, or malicious payloads into Git.
- Do not rewrite original labels. Store the publisher label and a separately governed normalized label.
- Do not use synthetic data as independent validation or as proof of deployed accuracy.
- Do not use the protected test partition for feature selection, threshold tuning, prompt/rule tuning, or model selection.
- Do not start Phase 3 model audit/training from this workstream.

## Acceptance gates

A source is accepted only after its source-specific legal/terms review, authenticity check, permitted purpose, label semantics, acquisition manifest, SHA-256 verification, row provenance, quality report, duplicate/conflict analysis, leakage review, and human-review requirements are satisfied. If any required fact is unknown, keep the source quarantined.

Phase 2 is not complete until every acquired source has a signed-off source record and the combined train/validation/protected-test manifests pass the leakage audit. The current state is **NOT ACCEPTED**.
