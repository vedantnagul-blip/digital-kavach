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
| GAP-012 | P1 | PARTIAL | Latest static AST audit on PR #34 head `1ab3919` generated 104 modules, 266 internal import edges, 13 external roots, one dynamic import site, zero unresolved project imports, zero parse errors and zero cycle components. The clean CI smoke imported 16/16 selected core modules. | The 266 edges have not been individually dispositioned; the single dynamic import is expected in the smoke-test harness but remains a bounded dynamic-import site; optional/platform/CLI paths are not fully runtime tested. | Complete source-context review and runtime tests for all supported optional/platform/CLI paths. Do not describe summary review as edge-by-edge review. |
| GAP-013 | P1 | PARTIAL | Architecture is a modular monolith with detection, feature, dataset, model, database, threat-intelligence, CLI and Streamlit packages. | ADRs and an ordered migration plan were not previously formalized. | Use the accompanying ADR and migration documents as the decision baseline; revisit only with evidence. |
| GAP-014 | P2 | RESOLVED ON EXECUTION BRANCH | `data/README.md` originally described expected/raw/processed files as if present; the tracked tree contains placeholders only in raw/processed/external. | Could mislead readers about data availability. | Clarification committed on this branch: table is now explicitly described as expected or previously generated local artifacts, and current tracked-tree contents are stated. No data was acquired or regenerated. |
| GAP-015 | P1 | PARTIAL | Static import graph identifies 13 external roots; requirements declares five packages without direct AST import roots. A CycloneDX environment SBOM and pip-audit run were generated in GitHub CI. The audit found Pillow 13.0.0 (CVE-2026-137940) and LightGBM 4.7.0 (CVE-2026-92786); the advisory response reported no fixed versions for either. | Dependency purpose, optionality and supply-chain exposure remain incompletely mapped; two known dependency vulnerabilities are unresolved. Pillow is transitive in the resolved environment; LightGBM is marked optional in requirements. | Review affected code paths and trust boundaries; update when upstream fixes are available, or remove/replace dependencies only after compatibility tests and owner approval. Record accepted residual risk explicitly. Keep audit failing while known advisories remain unresolved. |
| GAP-016 | P2 | RESOLVED ON EXECUTION BRANCH — CI PENDING | `.github/workflows/train-models.yml` previously triggered collection, cleaning, training and intelligence DB update on `phase-6/**` and `phase-8/**` pushes. The push trigger has been removed; `workflow_dispatch` is now the only trigger. A regression test guards against reintroducing push/schedule triggers. | Branch pushes can no longer start data acquisition or model training automatically. Manual dispatch remains an operator-controlled capability and is not itself proof of dataset/licence approval. | Keep manual dispatch restricted through repository environment/approval policy before future phase execution. CI validation of the workflow and regression test is pending. |
| GAP-017 | P2 | RESOLVED ON EXECUTION BRANCH — CI REVALIDATION PENDING | `scripts/phase1_windows_baseline.ps1` invoked a nonexistent `main.py check-env` command; CI also ran the full test suite twice in one Windows job. The second run encountered an empty SQLite file created during the first run, and two DB integration tests incorrectly treated that uninitialized file as a populated database. | Baseline evidence contained a misleading command failure and the second test run was not repeatable on a clean runner. | Collector now uses `python -m pip check` for dependency consistency, CI runs the collector without duplicating the already-executed test suite, and DB integration tests check the expected schema read-only before using a local DB. Added a regression test for empty SQLite files. Await latest cross-platform CI. |

## Original requirement register reconciliation

The earlier reports refer to broad DK ID ranges, but do not contain the exact authoritative wording of all 60 items. No row in this file is assigned a DK identifier. The exact DK register is **BLOCKED**, not passed, partially reconstructed or silently replaced.

## 340+ audit dimensions

No invented 340+ matrix is included. The requirement is **BLOCKED** until an authoritative, stable-ID catalogue and definitions are provided. Each dimension must eventually have an individual status, source/test reference, impact, root cause, remediation, regression evidence and reviewer decision.

## Phase boundary

This register records audit findings only. It does not authorize dataset acquisition, training, detector redesign, Phase 2 or deployment.


## Additional current supply-chain evidence (2026-12-26)

The Phase 1 CI experiment generated a CycloneDX SBOM and ran pip-audit against the resolved requirements. On latest run 51965142878, the SBOM and runtime smoke were generated and uploaded; pip-audit failed the job because it identified two advisories with no fixed version returned by the audit source at capture time:

- Pillow 13.0.0 — CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9). The advisory describes a crash in ImageMath integer division/modulo for crafted mode-I image data when the affected operations are invoked.
- LightGBM 4.7.0 — CVE-2026-92786 (GHSA-fhjh-xqqj-cjf5). The advisory describes unsafe parsing of malicious text model structures during SHAP feature-contribution prediction.

The audit did not establish that these vulnerable code paths are reachable through the Digital Kavach application. Pillow is present in the resolved dependency tree; LightGBM is declared optional. No dependency was removed or downgraded in this Phase 1 audit. The CI audit remains failing until a compatible upstream fix or reviewed dependency-removal/mitigation decision is implemented. See workflow run 51964142933 and artifact IDs 17918197578 (Python 3.12) and 17918641125 (Python 3.11).


## Latest CI revalidation (PR #34 head `1ab3919ed23037f907eefd527d3226ecbb8c0785`)

- Python regression matrix [run 51965142945](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142945): Python 3.11 and 3.13 both passed; each reports **330 passed, 10 skipped**.
- Cross-platform matrix [run 51965142878](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142878): Ubuntu and Windows, Python 3.11 and 3.12 all passed their test jobs; each Linux suite is recorded in the separate test run above. The workflow overall failed only in the supply-chain job because of the two unresolved advisories.
- Static dependency graph [run 51965142881](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142881): success; generated and uploaded artifact ID `17918263280`.
- Windows-hosted baseline collector artifacts: Python 3.11 artifact `17918876875` and Python 3.12 artifact `17918767308`. The inspected Python 3.11 JSON records Windows 10.0.26100, Python 3.11.9, successful `main.py --help`, successful `pip check`, zero model binaries and three metadata files without model hashes/training provenance. It records a CI-created SQLite file and only placeholder raw/processed/external data. This is hosted CI evidence, not the operator's local baseline.
