# Phase 1 — current-main execution record

**Captured:** 2026-12-26  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Audited ref:** `main`  
**Audited commit:** `60f81f5b43f0ee8a2ebabae1723d8c48be6a6e6e`  
**Audit branch:** `audit/phase1-current-main-2026-12-26`  
**Disposition:** **OPEN — NOT ACCEPTED**. Phase 2 remains **BLOCKED**.

This record is a fresh snapshot of the live main branch. Earlier reports are historical inputs only; findings below were checked against files and GitHub evidence at the SHA above.

## 1. Repository snapshot

The recursive Git tree API returned a complete, non-truncated tree:

| Measure | Current tracked state |
|---|---:|
| Tracked blob entries | 186 |
| Python source files | 102 |
| Python test files under `tests/` | 39 |
| Documentation files under `docs/` | 26 |
| GitHub Actions workflow files | 5 |
| Tracked `.joblib` model artifacts | 0 |
| Tracked model metadata files | 3 (Brand, Message, URL) |
| Default branch | `main` |

The 186 count is the API's blob count, not a count of all tree objects (directories are separate tree objects). The tree was not truncated.

Top-level tracked files include `.env.example`, `.gitignore`, `README.md`, `app.py`, `main.py` and `requirements.txt`. The source tree includes detection, datasets, models, features, database, threat-intelligence, scripts, CLI and Streamlit components.

## 2. Branch and pull-request inventory

The repository branch endpoint returned the following 29 branch refs at capture time:

- `main`
- `arena/acc87a2a-digital-kavach`
- `audit/phase1-static-graph-ci-2026-12-26`
- `audit/phase-1-baseline-2026-12-26`
- `audit/phase-1-complete-acceptance-2026-12-26`
- `audit/phase-1-followup-2026-12-26`
- `audit/phase-1-revalidation-2026-12-26`
- `docs/algorithm-inventory-audit`
- `feature/four-model-architecture`
- `feature/rules-json-pattern-generalization`
- `feature/streamlit-scanner-ui`
- `improve/production-readiness-foundation`
- `phase-1/reconciled-foundation`
- `phase-3/advanced-detection-model-improvement`
- `phase-4/detection-engine-integration`
- `phase-4/reconciled-main`
- `phase-5/reconciled-main`
- `phase-5/threat-intelligence-data-quality`
- `phase-6/dataset-audit`
- `phase-6/message-model`
- `phase-7/production-hardening`
- `phase-7/windows-acceptance`
- `phase-8/auxiliary-dataset-governance`
- `phase-8/independent-url-benchmark-audit`
- `phase-8/model-evaluation-hardening`
- `phase-8/temporal-url-audit-mainline`
- `phase-8/temporal-url-benchmark`
- `release/production-readiness-and-package`
- `repair/verdict-engine-regressions`

Branch names do not establish acceptance. The purported Phase 1 completion branch `audit/phase-1-complete-acceptance-2026-12-26` is at `b314c84df053d0635c18d5b69671f7d83c8efbb8`; comparison against current main reports it is three commits behind with no unique commits ahead. It is not evidence that current main has passed the gates.

Pull request search returned 29 PR records. Material current Phase 1 PR state:

| PR | State | Current finding |
|---|---|---|
| #26 | Merged | Historical baseline audit |
| #27 | Merged | Historical main revalidation |
| #28 | Merged | Added Windows baseline collector, AST import audit generator and initial execution status |
| #29 | Merged | Corrected follow-up status; its merge commit is current main |
| #30 | Open, draft | Adds a CI workflow to generate static import graph evidence; not merged |

PR #29 is merged at `60f81f5b43f0ee8a2ebabae1723d8c48be6a6e6e`. PR #30 remains an open draft and is not part of current main. No PR was merged or closed as part of this execution.

The other Phase 3–8 branches and PRs require individual diff, ancestry, test and acceptance review before their work can be treated as current-main capability. They are not automatically reconciled merely because similarly named branches exist.

## 3. Current workflows and CI evidence

Current main contains these five workflows:

1. `.github/workflows/python-tests.yml`
2. `.github/workflows/tests.yml`
3. `.github/workflows/source-package.yml`
4. `.github/workflows/temporal-url-benchmark.yml`
5. `.github/workflows/train-models.yml`

The two Python-test workflows overlap in name/purpose but use different matrices and execution scopes. This duplication needs an explicit CI ownership/coverage decision; it is not assumed to be harmless.

Current-main push runs retrieved for SHA `60f81f5...`:

- Python tests run `51960306974`: completed SUCCESS. Both Python 3.11 and 3.13 jobs succeeded, including dependency installation, `compileall` and `pytest -q`.
- Python tests run `51960306933`: completed SUCCESS.
- Source ZIP run `51960306934`: completed SUCCESS.

Run `51960306974` was inspected at job-step level. This is GitHub-hosted CI evidence, not a local run on the project owner's Windows workstation.

PR #30 static graph workflow run `51960473507` completed SUCCESS. Its job executed the generator, checked for parse errors and uploaded artifact `phase1-static-import-graph` (artifact ID `17916891962`, SHA-256 digest `5ec56a62368653c5470ecf8f4fe36a94d2491a53619a034ce0b80d7c0ca09bbe`). The artifact was generated from PR #30's head SHA `4267f6966165f37b3c9e8248934f7d3964f64394`, not from current main. The artifact still requires manual content inspection; successful generation is not graph review or runtime import validation.

## 4. Material source findings revalidated against current main

### F1 — Inference failures are still collapsed into numeric zero scores

**Current file:** `models/prediction.py`, blob SHA `a24a1d1fa0d6e453f172a6b390061dba45309a10`.

At current main:
- `predict_proba()` returns `[0.0] * len(values)` when the model is missing (line 134).
- Its broad exception handler also falls through to a zero-score list (lines 147–149).
- `predict_proba_features()` repeats the missing-model zero result (line 155) and exception-to-zero result (lines 168–170).

**Status: CONFIRMED, P0.** A caller cannot distinguish model-unavailable or inference-failed from a valid low-risk score. A typed result contract and consumer migration are required. Do not patch only the helper without auditing every caller and test.

### F2 — Input validation is still outside the typed public scan boundary

**Current file:** `detection/risk_engine.py`, blob SHA `d9a4fe51d9fb99445f0e43e203a19c0c071aef50`.

At current main:
- `scan_url()` calls `_validate_scan_input()` before its try block (lines 295–299).
- `scan_message()` does the same (lines 303–307).
- `scan_qr_payload()` validates before downstream result construction (line 321).
- General `scan()` validates before dispatch (line 331).

**Status: CONFIRMED, P1.** Invalid type/size inputs may escape the intended typed scan-result boundary. Exact behaviour for each public entry point must be captured in tests before a safe migration.

### F3 — Healthcheck intentionally does not verify executable model readiness

**Current file:** `scripts/healthcheck.py`, blob SHA `f0de093e7c614745458c63337d98a19cbc1a48d6`.

The module docstring explicitly says it never loads joblib files. The implementation checks artifact filenames and JSON metadata presence/parseability and reports this as filename-only inspection. It does not verify artifact hashes, deserialize models, validate feature/preprocessing compatibility or perform bounded inference.

**Status: CONFIRMED, P1.** Service/database health must be separated from per-model readiness. Do not load untrusted pickle/joblib artifacts as part of an unauthenticated routine health endpoint; readiness verification needs a defined trusted-artifact boundary.

### F4 — Public verdict type remains incomplete

**Current files:** `detection/__init__.py` (blob `cb7b20e02da8c7e8ff7f4130b5a194bd70f76534`) and `detection/evidence_aggregator.py` (blob `bc3d9ca57e38d35e10693dbcc8521ffeb0c6cdd7`).

The result type documents SAFE / SUSPICIOUS / SCAM. Aggregation maps a numeric score to those verdicts and adds UNVERIFIED for some URL/domain cases. It does not provide the requested complete public states for evidence-limited safe, insufficient evidence, invalid input and analysis failure.

**Status: CONFIRMED, P1.** A versioned state machine and cross-consumer migration remain required.

### F5 — Tracked model artifacts and metadata

Current tracked tree contains no `.joblib` files and has three metadata JSON files only. The Brand metadata warns its model was trained entirely on synthetic `.example` lookalikes and is auxiliary only. The Message metadata warns that most Indian-language examples are synthetic and disallows real-world accuracy claims. The URL metadata describes a historical PhiUSIIL model and says output is a signal, not proof of fraud.

**Status: CONFIRMED, P1.** Metadata is not an executable artifact or model readiness proof. Ignored/local artifacts on the developer's Windows machine remain unknown until the operator baseline is run.

### F6 — Dataset registry is metadata, not acquisition or approval evidence

**Current file:** `datasets/registry.py`, blob SHA `315f057c970bba00d7c81788dec0cd188051587c`. Its module documentation explicitly says it is metadata only and does not claim a dataset was downloaded. `data/README.md` describes raw/processed files expected in a populated local data directory, but the tracked tree's `data/raw` and `data/processed` directories contain only placeholders. The three committed Indian message datasets are explicitly synthetic.

**Status: CONFIRMED, P1.** A source registry does not establish actual acquisition, immutable source hashes, row-level lineage, license approval or an independent reviewed test set. Dataset work remains outside Phase 1 and must not be started until Phase 1 is accepted.

## 5. Audit utility review and evidence limits

`scripts/phase1_dependency_audit.py` uses Python AST parsing to collect modules, static import edges, external import roots, dynamic import sites, parse errors and strongly connected components. Its docstring and generated report correctly disclose that it is not a runtime import trace, full SBOM or proof of runtime reachability.

The generator's current implementation has an evidence limitation: its `unresolved_imports` list is initialized but never populated. Therefore the generated report's unresolved-import field is not a meaningful completeness measure. Its internal-edge matching also needs manual review for package/submodule resolution and relative imports. This is a tooling defect to repair before using the graph as a complete dependency audit.

The static workflow PR #30 executed successfully on its own head, but it is not merged, and its graph artifact has not yet been manually inspected in this execution record. Do not describe the graph review as complete.

## 6. Phase 1 mandatory gates

| Gate | Status | Exact missing evidence / next action |
|---|---|---|
| Current main SHA and complete tracked tree inventory | PASS | Snapshot recorded above; refresh if main advances during this work. |
| All branches and PRs inventoried | PARTIAL | Current refs and 29 PR records inventoried. Full diff/test/acceptance reconciliation of every Phase 3–8 branch is not complete. |
| Material P0/P1 findings revalidated | PASS for F1–F6 | Findings above checked against current-main source/blob SHAs. Full 340+ dimension cross-check remains separate. |
| Exact original DK-001–DK-060 register | BLOCKED | Canonical source and exact original wording are not present in the inspected current tracked tree or Phase 1 records. Project owner must provide or identify the original register. Do not recreate it. |
| Individually evidenced 340+ dimension audit | BLOCKED | No canonical 340+ dimension catalogue with stable IDs and definitions is available in current main. Need the authoritative dimension register or approved taxonomy before assessment; do not fabricate dimensions to meet a count. |
| Repository-wide import graph generated and manually reviewed on current main | BLOCKED | PR #30 artifact is from a separate head SHA and not yet inspected; current-main run and manual review are outstanding. |
| Runtime importability and dependency/SBOM review | BLOCKED | Static AST extraction does not prove runtime imports; complete dependency lock/SBOM and clean-environment import checks are not established. |
| Architecture ADRs and migration plan | PARTIAL | Modular-monolith shape and incremental boundaries exist in earlier docs; a complete decision record set with options, consequences, owners and sequencing is missing. |
| Dataset provenance/licensing inventory | PARTIAL | Registry and existing reviews are present; acquisition manifests, row lineage, source-by-source legal decisions and independent validation approvals are not complete. No acquisition is authorized in Phase 1. |
| Local Windows baseline | BLOCKED | Run `scripts/phase1_windows_baseline.ps1 -RunTests` from the actual project root on the owner's Windows machine and review `reports/phase1/local_windows_baseline.json`. CI cannot substitute for this. |
| Local model/database inventory | BLOCKED | Ignored files and local databases are not visible in the Git tree; the Windows baseline and operator confirmation are required. |
| Phase 1 acceptance report | NOT ACCEPTED | Mandatory blockers above remain open. |

## 7. Phase boundary and safety

- No dataset was downloaded or acquired.
- No model was trained or modified.
- No detector, scoring or verdict runtime behaviour was changed during this evidence refresh.
- No deployment or release was performed.
- `main` was not modified by this audit branch.
- Phase 2 is not started and remains blocked until every Phase 1 mandatory gate is accepted with evidence.

## 8. Reproduction references

- Current main: `60f81f5b43f0ee8a2ebabae1723d8c48be6a6e6e`
- Current-main Python tests: [run 51960306974](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51960306974)
- Current-main Python tests: [run 51960306933](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51960306933)
- Current-main source ZIP: [run 51960306934](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51960306934)
- Static graph evidence workflow (PR #30 head only): [run 51960473507](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51960473507)
- Static graph artifact: `phase1-static-import-graph`, artifact ID `17916891962`
