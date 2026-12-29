# Digital Kavach — Phase 1 Repository Verification and Baseline Audit

**Audit date:** 2026-12-29  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Audited ref:** `main`  
**Audited commit:** `73e7ada00a00bfb9fa7dda25de627ad1a492d31b`  
**Commit subject:** Merge PR #57 — P1.03 record revalidation and request legal/license disposition  
**Audit execution branch:** `audit/phase1-baseline-revalidation-2026-12-29`  
**Status:** PARTIAL — repository baseline documented; owner-local Git/Windows state and several external governance approvals remain unavailable.

## 1. Objective and scope

This is a source-backed revalidation of the repository at the exact commit above. It records the remote GitHub repository state and tracked source tree. It does not claim access to the operator's local checkout, untracked/ignored files, local environment, local database, local model binaries, or local Git working tree.

No application code, dataset, database, or model artifact was changed, acquired, regenerated, or overwritten. The only intended changes in this audit branch are the three Phase 1 documentation deliverables.

## 2. Git and repository baseline

| Item | Observed result |
|---|---|
| Repository | Public GitHub repository `vedantnagul-blip/digital-kavach` |
| Default branch | `main` |
| Audited branch head | `73e7ada00a00bfb9fa7dda25de627ad1a492d31b` |
| Latest commit date | 2026-12-28 19:23:11 UTC |
| Remote branch protection flag | `protected: false` |
| Repository rulesets | GitHub API returned an empty list |
| Local `git status` / untracked files | NOT ASSESSED — no local checkout was available through the GitHub repository interface |
| Repository access | Connected GitHub integration reported pull and push permissions; no administrator permission |

The audit branch was created from the audited `main` commit. No write was made to `main`.

## 3. Project structure and entry points

The tracked tree contains the requested modular packages: `config/`, `database/`, `detection/`, `features/`, `models/`, `datasets/`, `threat_intelligence/`, `scripts/`, and `tests/`. It also contains `data/`, `docs/`, and `.github/workflows/`.

Confirmed entry points:
- `main.py`: supported command-line interface; exposes `scan`, `batch`, `status`, `collect`, `clean`, `train`, `evaluate`, `update`, and `report`.
- `app.py`: Streamlit application; README documents `streamlit run app.py`.
- No `setup.py` was found. `pyproject.toml` is present with project metadata and tool configuration.

The README documents Windows PowerShell and macOS/Linux installation. Windows uses the hash-pinned `requirements.lock`; macOS/Linux instructions still use the unpinned `requirements.txt`. The README describes Python 3.11–3.13 compatibility on Ubuntu and 3.11–3.12 on Windows. `pyproject.toml` declares Python `>=3.11.5`.

## 4. Dependencies and configuration

Observed tracked dependency/configuration files:
- `requirements.txt` — direct runtime requirements, including `soupsieve==4.1.6`; LightGBM is intentionally omitted in the current file.
- `requirements-dev.txt`, `requirements.lock`, and `requirements-dev.lock` — development input and hash-pinned lock files.
- `pyproject.toml` — Ruff, mypy, Bandit and pytest configuration.
- `.env.example` — example environment configuration.
- `config/settings.py`, `config/input_validation.py`, `config/security/pip_audit_exceptions.json` — settings, validation and dependency-exception policy.

A fresh dependency installation and local `pip check` were not run because the local checkout/runtime is unavailable. Existing GitHub CI runs are recorded separately below.

## 5. Targeted defect reproduction and disposition

### GAP-001 — Empty input can receive SAFE

**CONFIRMED.** `detection/risk_engine.py` converts `None` to an empty string in `_validate_scan_input`. `detection/message_detector.py` emits an `empty_input` signal with zero weight and returns. `detection/evidence_aggregator.py` maps a zero score to `SAFE` for message input; the special unknown-domain downgrade applies only to URL/domain input. Therefore an empty message can reach a SAFE verdict. The existing UI separately rejects blank input, but the public engine/CLI path does not establish the same invariant. No regression test covering this public engine case was found in the inspected test file.

**Required fix:** reject blank input at the public scan boundary or return an explicit `UNVERIFIED`/invalid-input result. Add direct tests for `None`, empty and whitespace-only values across public entry points. Do not call this resolved in Phase 1; implementation belongs in a later authorized remediation phase.

### GAP-002 — Missing or failed ML inference returns zero scores

**CONFIRMED.** `models/prediction.py` returns zero scores when the model is `None` and also catches inference exceptions before returning zero scores. `predict_proba_features` follows the same pattern. This API conflates unavailable/failed inference with a valid zero-risk score. Some detector paths separately check whether a model is loaded and expose `None` metadata, but the prediction helper contract itself remains ambiguous and must be treated as a confirmed design defect.

**Required fix:** introduce an explicit unavailable/error outcome (typed result or raised, handled exception), then migrate callers and add tests for missing, corrupt, incompatible and throwing models. Do not silently treat the returned zero as a SAFE decision.

### GAP-003 — Training workflow authorization

**PARTIAL / CONTROL GAP CONFIRMED.** `.github/workflows/train-models.yml` is now triggered only by `workflow_dispatch`; branch-push and schedule triggers are absent. This is a meaningful improvement over the older push-trigger finding. However, the workflow itself does not declare a protected GitHub Environment, required reviewer gate, or preflight that checks formal Phase 2 acceptance and the required dataset/legal approvals before collection and training. A manual trigger is not equivalent to an authorization gate.

**Required fix:** keep training disabled until an explicit approved gate exists. Before any training is authorized, add a fail-closed preflight and protected environment/reviewer policy that checks the canonical Phase 2 acceptance evidence. No training was started by this audit.

### GAP-004 — Dependency vulnerabilities and exceptions

**PARTIAL.** The current exception file records Pillow 13.0.0 / CVE-2026-137940 with an exact-version exception reviewed 2026-12-28 and expiry 2027-01-09. The exception explicitly says this is a temporary risk acceptance, not remediation. The current `requirements.txt` comments state LightGBM is intentionally omitted because of CVE-2026-92786. The older master gap register describes both Pillow and LightGBM as current findings; the LightGBM portion is stale relative to the current runtime declaration and must not be repeated as an installed current dependency without a fresh resolved-environment SBOM/audit.

**Required fix:** re-run pip-audit against the locked runtime and dev environments; preserve raw reports and SBOM; verify the resolved package versions; re-check Pillow advisory before expiry; obtain authorized legal/license disposition. No fresh local audit is claimed here.

### GAP-005 — Model artifact availability and integrity

**CONFIRMED for tracked repository state.** The tracked `models/saved/` tree contains metadata files but no tracked `.joblib` model binaries. The README also explicitly says model files are not committed and must be provisioned from a trusted training run. Local ignored artifacts cannot be inferred from the remote tree. Metadata presence alone does not prove a model can be loaded or used.

**Required fix:** the operator must run the read-only local Windows baseline collector; any locally provisioned artifacts must be inventoried by path, size and SHA-256 and checked against trusted metadata. Do not train or replace artifacts as part of this audit.

### GAP-006 — Branch protection and CI requirements

**CONFIRMED.** The GitHub branch response reports `main.protected=false`; the repository rulesets endpoint returned an empty list. Thus no branch-protection/ruleset requirement is evidenced for `main`. CI workflows exist, but successful workflow runs do not create branch protection or make checks required.

**Required fix:** repository administrator should configure branch protection or a ruleset requiring review and the intended CI checks. The connected integration does not have administrator permission to configure this. No settings were changed.

### GAP-007 — Dataset licensing and protected-test governance

**PARTIAL / BLOCKED.** The tracked data tree contains synthetic message CSVs and validation templates; raw, processed and external data directories contain placeholders in the tracked tree. `data/README.md` explicitly warns that synthetic examples are not independent real-world validation. The execution register records outstanding human review/adjudication, legal/terms approval, SMS campaign review, PhiUSIIL feature approval and protected-test custodian/access authorization. Dataset registry metadata is not itself proof of acquisition, licence permission, independent human labels or protected-test authorization.

**Required fix:** retain the Phase 2 gate as blocked until each source has traceable terms/licence evidence, acquisition provenance, human review, privacy review and protected-test custody/access approval. Phase 1 performed no acquisition.

### GAP-008 — Inconsistent execution documentation

**CONFIRMED.** The current `docs/PROJECT_EXECUTION_REGISTER.md` records P1.03 as FINAL_ACCEPTANCE_REVIEW / NOT ACCEPTED pending authorized written legal/license disposition, while older sections and prior audit text include historical statuses and baseline SHAs. Its current phase table still marks Phase 1 IN_PROGRESS. The current `docs/MASTER_GAP_REGISTER.md` contains historical audit sections from earlier commits; those are retained as historical evidence and must be distinguished from this revalidation. The requested `docs/BASELINE_AUDIT.md` did not exist on the audited `main` branch.

**Required fix:** preserve historical entries and append commit-bound revalidation addenda; do not rewrite prior results as if they were observed at the current commit.

## 6. GitHub Actions evidence

For audited commit `73e7ada00a00bfb9fa7dda25de627ad1a492d31b`, the GitHub API returned these completed push-triggered runs:

| Workflow | Run ID | Result |
|---|---:|---|
| Build source ZIP | 52367877909 | success |
| Secret and repository hygiene | 52367878129 | success |
| Code quality and static analysis | 52367877855 | success |
| Python tests | 52367877899 | success |
| Phase 2 controlled UCI dataset acquisition | 52367877896 | success |
| Python tests (second workflow) | 52367877829 | success |

The successful Phase 2 workflow run is workflow execution evidence only. It is not Phase 2 acceptance, legal approval, protected-test authorization, or authorization for model training. No test suite was executed locally during this audit.

## 7. Files inspected

The audit inspected repository metadata, branch metadata and recursive tracked tree, plus the following source/configuration/evidence files:
- `README.md`, `pyproject.toml`, `requirements.txt`, `requirements.lock`, `requirements-dev.lock`, `main.py`, `app.py`
- `config/input_validation.py`, `config/security/pip_audit_exceptions.json`
- `detection/risk_engine.py`, `detection/message_detector.py`, `detection/evidence_aggregator.py`
- `models/prediction.py`
- `.github/workflows/train-models.yml`
- `data/README.md`
- `docs/MASTER_GAP_REGISTER.md`, `docs/PROJECT_EXECUTION_REGISTER.md`, `docs/PHASE_1/03_DEPENDENCY_INVENTORY_SUPPLY_CHAIN_BASELINE_2026-12-28.md`
- `tests/test_risk_engine.py`, `tests/test_prediction.py`, `tests/test_phase1_reconciliation.py`
- `scripts/phase1_windows_baseline.ps1`

## 8. Tests executed and results

- GitHub Actions: six push-triggered runs listed above — all reported `completed / success`.
- Local pytest: NOT RUN; no local checkout/runtime was available.
- Local `pip check`: NOT RUN.
- Local PowerShell baseline collector: NOT RUN; operator-local machine state is unavailable.
- Fresh local pip-audit/SBOM: NOT RUN.
- No new tests were added because Phase 1 is an audit/documentation-only scope and no application code was modified.

## 9. Prioritized implementation plan

1. **P0:** fix empty/blank public scan input so it cannot produce SAFE; add regression tests.
2. **P0:** replace zero-on-missing/error ML inference semantics with explicit unavailable/error outcomes and migrate callers.
3. **P0:** enforce Phase 2 acceptance and protected approval before any collection/training workflow can execute.
4. **P1:** obtain owner-local Windows baseline (Git status, Python/pip, local DB/data/model artifact inventory and tests).
5. **P1:** establish branch protection/ruleset with required checks and review.
6. **P1:** complete dependency audit against both locks; resolve or time-limit the Pillow exception with fresh evidence and authorized risk/legal review.
7. **P1:** close dataset licensing, human adjudication, PhiUSIIL feature and protected-test custody gates before Phase 2.
8. **P2:** reconcile historical documentation using append-only, exact-commit evidence.

## 10. Security implications

The two P0 behavior defects can undermine the trustworthiness of a scam-screening verdict: blank input can be mapped to SAFE, and model inference failure can be represented as a zero score. Training remains operator-triggered but lacks an in-workflow formal Phase 2 approval preflight. Main has no observed branch protection. The Pillow advisory remains under a temporary, expiring exception. No evidence in this audit supports production certification.

## 11. Remaining and blocked requirements

- Operator-local Git status and ignored/untracked files: BLOCKED.
- Operator-local Windows Python environment, database and model artifacts: BLOCKED.
- Fresh local full test run and package audit: NOT RUN.
- Canonical DK-001–DK-060 source and 340+ dimension catalogue: BLOCKED unless supplied in authoritative repository files; no such source was identified in the inspected tree.
- Legal/license disposition and Phase 2 governance approvals: BLOCKED.
- Branch protection configuration: BLOCKED for this integration due to lack of administrator permission.

## 12. Acceptance decision

**Acceptance status: PARTIAL (not PASS).**

The remote repository baseline and targeted findings are documented with commit-specific evidence, and no data/model artifacts were overwritten. Phase 1 cannot be declared fully complete because local Git/Windows state is unverified, P0 defects remain, training authorization enforcement is incomplete, dependency/legal risk remains, and governance requirements are outstanding. This report does not authorize Phase 2, model training, deployment, or changes to the detection engine.
