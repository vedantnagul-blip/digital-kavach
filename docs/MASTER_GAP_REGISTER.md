# Digital Kavach — Source-backed master gap register

**Audit ref:** `main` at `cdeb19c657b1f42ced09d609526edcf327006e3f` (2026-12-26)  
**Execution branch:** `audit/phase1-acceptance-final-2026-12-26`  
**Purpose:** Record independently verifiable gaps without fabricating the unavailable original DK register or a claimed 340+ dimension catalogue.

## Status vocabulary

- **CONFIRMED** — reproduced from current source or authoritative repository evidence.
- **PARTIAL** — some implementation/evidence exists, but the acceptance requirement is not met.
- **BLOCKED** — required source evidence or owner-provided canonical input is unavailable.
- **NOT ASSESSED** — no defensible conclusion has been reached.
- **RESOLVED** — a correction is committed and regression/CI evidence is recorded.

This register is an audit of observed gaps. It is **not** a reconstruction of DK-001–DK-060.

## Confirmed and partially confirmed gaps

| ID | Priority | Status | Evidence / affected area | Impact | Required remediation |
|---|---|---|---|---|---|
| GAP-001 | P0 | CONFIRMED | `models/prediction.py`; `predict_proba` and `predict_proba_features` return zero scores when model is unavailable or inference raises. | Callers cannot distinguish a valid low score from unavailable/failed inference; a failure may be interpreted as benign evidence. | Introduce typed inference outcomes and migrate every caller; add missing/corrupt/incompatible/raising-model regression tests. |
| GAP-002 | P1 | CONFIRMED | `detection/risk_engine.py`; public scan methods validate before their typed result/error boundary. | Invalid type/size input may escape as exceptions rather than a stable invalid-input result. | Define and test typed public-boundary validation across URL/message/QR/general scan methods. |
| GAP-003 | P1 | CONFIRMED | `scripts/healthcheck.py`; metadata/filename checks do not establish executable model readiness. | Service health can be mistaken for model capability readiness; hash/schema/smoke checks are absent. | Separate service liveness from model readiness; define trusted artifact boundary and verify hashes/schema/smoke inference before declaring a model ready. |
| GAP-004 | P1 | CONFIRMED | `detection/__init__.py`, `detection/evidence_aggregator.py`, consumers. | Public verdict states do not yet express all evidence-limited, insufficient, invalid and analysis-failed states end-to-end. | Version the verdict contract and migrate API/CLI/UI/persistence with compatibility tests. |
| GAP-005 | P1 | CONFIRMED | `models/saved/` tracked tree has metadata only; no tracked `.joblib` model artifacts. | Repository alone cannot demonstrate trained model readiness. Local ignored artifacts are unknown. | Obtain operator Windows inventory; validate trusted local artifacts separately. Do not train in Phase 1. |
| GAP-006 | P1 | CONFIRMED | `datasets/registry.py`, `data/README.md`, tracked data tree. Registry is metadata, not acquisition proof; tracked raw/processed dirs are placeholders; committed Indian message corpora are synthetic. | Data provenance, legal permissions and independent evaluation readiness cannot be inferred from registry entries or synthetic samples. | Phase 2 must use source-specific approval, immutable manifests, hashes, row-level lineage, split isolation and protected human-reviewed holdouts. No acquisition is authorized in Phase 1. |
| GAP-007 | P1 | PARTIAL | Six workflows now exist, including two Python-test workflows with overlapping names/scopes. | CI ownership and coverage duplication are not explicitly rationalized. | Document workflow responsibilities and avoid deleting/merging workflows until trigger, matrix and required-check coverage is reviewed. |
| GAP-008 | P1 | PARTIAL | `docs/ALGORITHM_INVENTORY.md`, `docs/DETECTION_PIPELINE.md`, `docs/FOUR_MODEL_ARCHITECTURE.md` describe architecture but contain historical baseline SHAs. | Readers may mistake historical snapshots for current-main verification. | Keep historical docs immutable; stamp new audit evidence with exact commit and source hashes. |
| GAP-009 | P1 | BLOCKED | Original canonical DK-001–DK-060 text was not located in current tracked files, branches, PRs or prior audit artifacts inspected. | No truthful one-to-one requirement crosswalk can be completed. | Project owner must supply or identify the authoritative register. Do not recreate its wording or IDs. |
| GAP-010 | P1 | BLOCKED | No authoritative 340+ dimension catalogue with stable IDs and definitions is present in inspected evidence. | A numeric checklist created from generic categories would be fabricated and cannot be independently assessed. | Supply the canonical dimension catalogue or approve a separately governed taxonomy in a future scope; do not manufacture 340 rows. |
| GAP-011 | P1 | BLOCKED | Local Windows baseline and ignored-file inventory are not executable/visible through repository CI. | Local Python environment, DB, model binaries, environment variables and actual Windows CLI/test behaviour remain unknown. | Run the committed read-only PowerShell collector on the operator's Windows checkout and review its JSON output. |
| GAP-012 | P1 | PARTIAL | Static AST import audit now generates module, internal-edge, external-import, unresolved-import, dynamic-import and cycle evidence. | Static analysis does not prove runtime importability, plugin discovery, environment compatibility or full dependency/SBOM closure. | Inspect current-main graph artifact, review all unresolved/dynamic/cycle records, then run clean-environment imports and dependency/SBOM review. |
| GAP-013 | P1 | PARTIAL | Architecture is a modular monolith with detection, feature, dataset, model, database, threat-intelligence, CLI and Streamlit packages. | ADRs and an ordered migration plan were not previously formalized. | Use the accompanying ADR and migration documents as the decision baseline; revisit only with evidence. |
| GAP-014 | P2 | RESOLVED ON EXECUTION BRANCH | `data/README.md` originally described expected/raw/processed files as if present; the tracked tree contains placeholders only in raw/processed/external. | Could mislead readers about data availability. | Clarification committed on this branch: table is now explicitly described as expected or previously generated local artifacts, and current tracked-tree contents are stated. No data was acquired or regenerated. |
| GAP-015 | P2 | PARTIAL | Static import graph identifies 13 external roots. `requirements.txt` also declares `dnspython`, `python-whois`, `pydantic`, `seaborn` and `imbalanced-learn`, for which no direct static import root was found. | Dependency purpose, optionality and supply-chain scope are not fully explained; AST absence does not prove unused. | Review each declared dependency's runtime/optional use, remove only in a separately tested change, and create a lock/SBOM plus vulnerability review. |
| GAP-016 | P1 | CONFIRMED | `.github/workflows/train-models.yml` runs dataset collection, cleaning, training and intelligence DB update on pushes to `phase-6/**` and `phase-8/**`, in addition to manual dispatch. | A branch push can initiate data acquisition/training without a separate approval event, which is unsafe while phase gates are strict. | Keep this workflow untriggered in Phase 1. Before Phase 2/3 execution, move collection/training behind explicit protected manual approval and enforce source/licence/data gates. This workflow was not run in the 100 most recent run records inspected. |

## Original requirement register reconciliation

The earlier reports refer to broad DK ID ranges, but do not contain the exact authoritative wording of all 60 items. No row in this file is assigned a DK identifier. The exact DK register is **BLOCKED**, not passed, partially reconstructed or silently replaced.

## 340+ audit dimensions

No invented 340+ matrix is included. The requirement is **BLOCKED** until an authoritative, stable-ID catalogue and definitions are provided. Each dimension must eventually have an individual status, source/test reference, impact, root cause, remediation, regression evidence and reviewer decision.

## Phase boundary

This register records audit findings only. It does not authorize dataset acquisition, training, detector redesign, Phase 2 or deployment.
