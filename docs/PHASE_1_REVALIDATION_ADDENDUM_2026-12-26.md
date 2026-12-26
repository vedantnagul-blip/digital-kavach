# Digital Kavach — Phase 1 Revalidation Addendum

**Revalidation date:** 2026-12-26  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Revalidated branch / commit:** `main` / `b911163b67a2d4fe8d18bfa81356c49256bb35f5`  
**Prior audit:** `docs/PHASE_1_BASELINE_AUDIT_2026-12-26.md`  
**Disposition:** Phase 1 remains OPEN. This document supersedes neither the historical baseline nor unperformed checks.

## 1. Why this addendum exists

The original Phase 1 audit was merged into `main` by PR #26. The current main commit is therefore newer than the original audit baseline. All material findings must be rechecked against the current tree before Phase 1 can close.

Current main is `b911163b67a2d4fe8d18bfa81356c49256bb35f5`. The merge commit has parents `3892c975bd1f41a56d4f9583f728fd04306e9ea2` and `ad6a17a1a99937d0f6e1733b337c9e27baf721bc`.

## 2. Revalidated facts

| Check | Current evidence | Result |
|---|---|---|
| Current branch | GitHub `main` branch API | Verified at `b911163b67a2d4fe8d18bfa81356c49256bb35f5` |
| Repository tree | Recursive tree at current SHA | 205 entries; 101 Python files |
| Audit PR #26 | Pull request metadata | Merged; merge commit is current main |
| Python CI | Runs 51956604785 and 51956604888 | Passed |
| Source ZIP CI | Run 51956604841 | Passed |
| CI environments | Workflow job records | Ubuntu and Windows; Python 3.11 and 3.12/3.13 as configured |
| Local operator run | No local checkout/runtime execution in this audit | Not assessed |
| Model artifact presence | Tracked tree inventory from baseline remains to be re-counted at this SHA; model metadata files exist | Artifact verification pending |
| DK-001–DK-060 | Exact full register not found in tracked repository search | One-to-one crosswalk not complete |
| 340+ dimension audit | No itemized evidence matrix yet | Not complete |

CI run links:
- [Python tests — matrix run](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51956604785)
- [Python tests — cross-platform run](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51956604888)
- [Source ZIP build](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51956604841)

The Python test runs completed successfully, including regression tests. The cross-platform run also completed the dataset audit on Ubuntu/Windows and parsed the PowerShell operational-acceptance script on Windows. This is CI evidence, not a local acceptance run on the project owner's machine.

## 3. Reproduced source findings at current main

### P0 — Inference failure is represented as a zero score

**File:** `models/prediction.py`

- `predict_proba()` returns a zero list when the model is missing, and catches broad inference exceptions before returning zeros.
- `predict_proba_features()` has the same failure-to-zero behaviour.
- A caller cannot distinguish unavailable model, failed inference, invalid model output and a genuine low-risk score from the returned numeric list alone.

**Impact:** a failed optional model can be interpreted as benign evidence.  
**Required repair:** typed prediction outcomes (success / unavailable / failed / invalid output), with callers explicitly handling each state. Add regression tests for missing, corrupt, incompatible and raising estimators.

### P0 — Public input validation is outside the scan error boundary

**File:** `detection/risk_engine.py`

- `scan_url()` and `scan_message()` call `_validate_scan_input()` before their analysis try/except blocks.
- `scan_qr_payload()` and the general `scan()` path also validate before a typed public result is created.
- Non-string and oversized values can raise `TypeError` / `ValueError` to callers rather than returning the requested `INVALID_INPUT` state.

**Required repair:** make public-boundary validation explicit and typed; do not swallow programmer errors or classify invalid input as safe. Preserve existing CLI/API compatibility with tests.

### P1 — Model health checks do not verify actual model readiness

**File:** `scripts/healthcheck.py`; **test:** `tests/test_phase7_healthcheck.py`

- Healthcheck reads artifact filenames and JSON metadata only.
- It does not deserialize artifacts, verify model hashes against the artifact, validate preprocessing/schema compatibility or run a bounded smoke inference.
- A corrupt or incompatible `.joblib` file accompanied by syntactically valid metadata can therefore appear ready.
- Zero artifacts currently yields service status `ok`. This is not automatically a defect if rule-only mode is an intentional supported operating mode; however, service health and ML capability readiness must be reported separately and unambiguously.

**Required repair:** expose separate rule-engine/service status and per-model readiness; verify artifact existence, hash, metadata schema, safe load and smoke inference. Never require ML for the offline rules-only mode unless policy explicitly says otherwise.

### P1 — Verdict contract remains incomplete

**Files:** `detection/__init__.py`, `detection/evidence_aggregator.py`, `detection/risk_engine.py`

- `RiskResult.verdict` documents `SAFE | SUSPICIOUS | SCAM`.
- The evidence aggregation result still uses score-based classification and uncertainty fields.
- The requested `SAFE_WITH_LIMITED_EVIDENCE`, `INSUFFICIENT_EVIDENCE`, `INVALID_INPUT` and `ANALYSIS_FAILED` states are not represented as a complete end-to-end public contract.

**Required repair:** define a versioned verdict enum/state machine and migrate serialization, API, CLI, dashboard, persistence and tests with compatibility coverage.

### P1 — Dataset governance exists but does not equal dataset acquisition approval

**Files:** `datasets/registry.py`, `datasets/validators.py`, `datasets/deduplication.py`, `datasets/preprocessing.py`, `models/training/train_all.py`, `reports/02_dataset_comparison.md`, `docs/PHASE_7_PUBLIC_DATASET_REVIEW.md`

Positive evidence:
- Registry entries record source URLs, declared licence/restrictions, label semantics and evidence URLs.
- Validators count missing values, duplicates, invalid labels and conflicting labels.
- URL and message deduplication removes conflicting-label groups rather than silently choosing one.
- URL splits are grouped by registered domain; message splits are grouped by message/template source.
- Training provenance records dataset and model SHA-256 values and environment versions.

Remaining limitations:
- The registry itself states it is metadata-only and does not prove a dataset was downloaded.
- Some sources are explicitly unavailable, restricted, non-commercial, or not verified for redistribution/training.
- Candidate public message datasets have only metadata/preview screening and are not approved independent test sets.
- No claim of independent, human-reviewed Indian-language test coverage is justified by these documents.

**Required repair:** preserve source-specific legal gates; create immutable acquisition manifests and row-level source lineage; keep uncertain-license sources disabled; do not import preview-only candidates into the protected test set.

## 4. Architecture assessment

The existing project is a modular monolith with packages for detection, features, datasets, threat intelligence, models, database, CLI and Streamlit. This is a sound deployment shape and should be retained.

Current components worth preserving:
- deterministic offline URL and message analysis;
- shared `Signal` and `DetectionResult` structures;
- local threat-intelligence index;
- evidence aggregation boundary;
- reproducible training utilities and grouped split helpers;
- CLI and Streamlit entry points sharing the Python detection engine.

Refactor incrementally:
1. formal detector protocol and capability declaration;
2. versioned typed evidence contract;
3. inference result contract distinct from a numeric score;
4. separate orchestration, scoring, verdict policy and explanation;
5. separate service health from model readiness;
6. explicit optional online-enrichment boundary.

**Dependency graph status:** a complete import graph and cycle analysis have not been established. Static inspection of selected core modules is not a substitute for a repository-wide generated graph. This remains a Phase 1 gate.

## 5. DK register reconciliation status

The original working register is known to contain 60 items grouped broadly as:
- DK-001–018: model, verdict, confidence and evidence reliability;
- DK-019–036: APK, attachment, QR/OCR, audio, email, lending, phone, transaction, campaign and OAuth capabilities;
- DK-037–046: URL and threat-intelligence capabilities;
- DK-047–060: datasets, validation, health checks, documentation and deployment.

The complete exact wording and per-item severity/evidence fields were not recovered from tracked files during this revalidation. Therefore no fabricated 60-row pass/fail table is supplied. Recover the canonical register and then classify every item as CONFIRMED, PARTIALLY CONFIRMED, INVALIDATED, NOT IMPLEMENTED or NOT ASSESSED with current-main evidence.

## 6. Phase 1 gate

| Gate | Status |
|---|---|
| Current main SHA and merged audit state verified | PASS |
| Existing material P0 inference defect rechecked | CONFIRMED |
| Invalid-input boundary defect rechecked | CONFIRMED |
| Healthcheck readiness semantics rechecked | PARTIAL — ambiguity and missing artifact validation confirmed |
| Current CI evidence retrieved | PASS |
| Dataset source/licence metadata inspected | PARTIAL — registry/report evidence exists; no complete legal approval |
| Complete DK-001–DK-060 crosswalk | NOT ASSESSED |
| 340+ dimension matrix with individual evidence | NOT ASSESSED |
| Complete repository dependency/import graph and cycle analysis | NOT ASSESSED |
| Architecture decision records and migration plan | PARTIAL |
| Local Windows test/model baseline | NOT ASSESSED |
| Phase 1 acceptance report | OPEN |

## 7. Next work required to close Phase 1

1. Recover and verify the exact canonical DK-001–DK-060 register.
2. Produce the 340+ dimension matrix with one status and evidence reference per dimension.
3. Generate the full static import graph and cycle report; validate dynamic imports separately.
4. Write architecture decision records and a staged migration map.
5. Re-count tracked model artifacts at the current SHA and validate model readiness separately from CI.
6. Perform local Windows baseline execution, including full pytest, healthcheck, CLI smoke scans and model availability checks, without training or overwriting artifacts.
7. Publish a final Phase 1 acceptance report with assessed, confirmed, resolved and remaining counts.

**No model training, dataset import, detection-code modification, deployment or main-branch change is authorized by this audit addendum. Phase 2 must remain blocked until the Phase 1 gates above are satisfied.**
