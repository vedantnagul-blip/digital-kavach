# Phase 1 execution status — initial evidence capture

**Status: OPEN — NOT ACCEPTED**

## Repository snapshot

- Repository: `vedantnagul-blip/digital-kavach`
- Default branch: `main`
- Latest verified main commit at audit start: `b5ed2fd49cc6833a82f25f1c914d6ea8360629ca`
- Audit branch: `audit/phase-1-complete-acceptance-2026-12-26`
- Latest main tree: 206 entries, 101 tracked Python files, 39 Python test files.
- Previous Phase 1 PRs #26 and #27 are merged. Their reports remain historical evidence, not proof that outstanding acceptance work is complete.

## Current repository inventory observations

At the audited main tree:

- `models/saved/` contains three metadata JSON files (Brand, Message and URL) and `.gitkeep`; no tracked `.joblib` model artifact is present.
- `data/raw/`, `data/processed/` and `data/external/` contain only placeholders.
- `data/synthetic/` contains three synthetic CSVs.
- `data/validation/` contains validation templates and approval template, not an approved independent validation corpus.
- Dataset registry documentation explicitly describes the registry as metadata-only; registry presence does not prove acquisition.
- The project contains five GitHub Actions workflows, including Python tests, training and temporal URL benchmark workflows.

These are tracked-tree observations. They do not describe ignored files on the developer's Windows machine.

## Revalidated source defects

The source revalidation addendum identifies the following unresolved high-impact issues:

1. `models/prediction.py`: missing model and broad inference exceptions can be represented as zero scores, conflating unavailable/failed inference with a low score.
2. `detection/risk_engine.py`: public input validation occurs before the typed scan exception boundary; non-string or oversized values may escape as exceptions.
3. `scripts/healthcheck.py`: health check inspects artifact filenames and metadata but does not load/hash-check/smoke-test model artifacts. Service health must be separated from model readiness.
4. Verdict contract remains incomplete for evidence-limited, insufficient-evidence, invalid-input and analysis-failed states.

These are audit findings, not repairs. No detection code or model artifacts were changed in this execution branch.

## Acceptance blockers

### G2 — Original DK register

The exact original wording of DK-001 through DK-060 was not found in the tracked main tree, the prior Phase 1 audit reports, repository branch/PR search results, or the available Library search results. The register must be supplied by the project owner if it exists outside these sources. No reconstructed IDs or descriptions are being presented as original findings.

### G3 — 340+ dimensions

A complete individually evidenced 340+ dimension matrix has not yet been produced. Do not count generic checklist rows as assessed dimensions. Each item still requires source/test evidence, impact, root cause, remediation, regression test and verification.

### G4 — Import graph

The recursive Git tree was enumerated, but a repository-wide import graph has not yet been generated and inspected. Static extraction must cover all tracked Python files and document dynamic-import limitations.

### G5 — Architecture

Prior reports describe the modular-monolith direction and incremental boundaries, but the requested ADR set and migration plan are not yet complete.

### G6 — Dataset provenance/licensing

Existing registry and public-source review are useful starting points. They do not establish actual acquisition, row-level lineage, immutable manifests or approval for every intended use. Source-specific licensing review remains incomplete.

### G7 — Windows baseline

This assistant session cannot execute commands on the operator's Windows computer. The included script `scripts/phase1_windows_baseline.ps1` collects a local environment, CLI, model-file and optional pytest baseline. Its output must be reviewed before this gate can pass.

### G8 — Model baseline

The tracked repository has no executable model artifacts. Local ignored artifacts may exist and must be inventoried on Windows. No model is declared ready based on metadata alone.

## Safety boundary

- No Phase 2 work started.
- No model training or dataset acquisition performed.
- No production deployment or configuration change performed.
- Main branch was not modified.
- Work is isolated on the audit branch.

## Artifacts added in this execution branch

- `scripts/phase1_windows_baseline.ps1`: read-only operator baseline collector; pytest execution is opt-in via `-RunTests`. It inventories local model files and metadata without loading model binaries, training models or downloading data.
- `scripts/phase1_dependency_audit.py`: standard-library AST-based import/dependency inventory generator. It emits machine-readable graphs and a summary when run from a complete checkout.

These scripts have been committed but have **not** been executed against the operator's Windows checkout in this session. Therefore G4 and G7 remain NOT VERIFIED. The graph generator's static-analysis limitations are explicitly recorded in its output.
