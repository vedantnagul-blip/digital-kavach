# Digital Kavach — P1.02 Python Compatibility and Environment Reproducibility Audit

**Audit date:** 2026-12-27  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Audited base:** `main` at merge commit `10d5533bb32c686ead99ceb58f553525bde5688c` (PR #42)  
**Execution branch:** `phase1/02-python-compatibility-environment-2026-12-27`  
**Sub-phase:** P1.02 — Python compatibility and environment reproducibility  
**Status:** IN PROGRESS — repository evidence collected; owner-machine verification and deterministic dependency resolution remain outstanding  
**Production status:** NOT APPROVED

## 1. Executive result

The repository has a credible automated compatibility baseline for Python 3.11 and 3.12 on Ubuntu and Windows, and Python 3.11 and 3.13 on Ubuntu. The exact main merge commit passed the corresponding CI workflows. However, the project does not yet have a fully reproducible installation contract: dependencies are specified with broad lower bounds, there is no lock/constraints file or package metadata, and the documented install procedure resolves whatever package versions are current at installation time.

This sub-phase therefore records a **verified compatibility baseline**, not a claim of fully reproducible environments. A clean, owner-controlled Windows installation remains outstanding. Dependency inventory, vulnerability remediation and a hash-verified lock strategy are deliberately assigned to P1.03 and are not silently pulled into this audit.

## 2. Audited repository and evidence

- Main merge commit: `10d5533bb32c686ead99ceb58f553525bde5688c`
- PR #42: https://github.com/vedantnagul-blip/digital-kavach/pull/42
- Execution branch: `phase1/02-python-compatibility-environment-2026-12-27`

### CI evidence on the exact main merge commit

| Workflow | Run | Result |
|---|---:|---|
| Python tests (Ubuntu, Python 3.11 and 3.13) | [52144306127](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/52144306127) | Both jobs SUCCESS |
| Cross-platform tests and runtime supply-chain audit | [52144306129](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/52144306129) | Ubuntu/Windows × Python 3.11/3.12 test jobs SUCCESS; runtime/SBOM audit job SUCCESS under the existing documented Pillow exception |
| Phase 2 controlled UCI evidence | [52144306149](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/52144306149) | Evidence workflow SUCCESS; this is not Phase 2 acceptance and does not authorize training |
| Source ZIP build | [52144306088](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/52144306088) | SUCCESS |

The workflow results prove the automated checks ran successfully for those hosted runners and exact commit. They do not prove compatibility with every future Python release or the user's local Windows machine.

## 3. Verified compatibility matrix

| Operating system | Python 3.11 | Python 3.12 | Python 3.13 | Python 3.14+ |
|---|---|---|---|---|
| Ubuntu | CI PASS | CI PASS | CI PASS | NOT TESTED |
| Windows | CI PASS | CI PASS | NOT TESTED | NOT TESTED |

**Evidence-backed support statement:** Python 3.11–3.13 has automated Linux coverage; Python 3.11–3.12 has automated Windows coverage. Python 3.14 and later are not verified. Do not describe the project as tested on "Python 3.11 or newer" without this qualification.

The matrix is split across two workflows:
- `.github/workflows/tests.yml`: Ubuntu and Windows, Python 3.11 and 3.12.
- `.github/workflows/python-tests.yml`: Ubuntu, Python 3.11 and 3.13.

This is valid coverage but not a single consolidated compatibility declaration. A later CI-hardening task may consolidate it after preserving the current tested coverage.

## 4. Environment and installation reproducibility findings

### 4.1 Dependency resolution

The tracked `requirements.txt` uses broad lower bounds (for example, `pandas>=2.0`, `numpy>=1.24`, `scikit-learn>=1.3`) rather than exact versions. Streamlit is the only listed package with an explicit upper bound. No `pyproject.toml`, `setup.py`, `setup.cfg`, `Pipfile`, `poetry.lock`, `uv.lock`, `requirements.lock` or constraints file exists in the audited tree.

Consequences:
- Re-running `pip install -r requirements.txt` at a later date can install different versions.
- A successful CI run does not freeze the package set used by a later local install.
- Transitive dependency versions are not fixed by the current manifest.
- No per-platform or per-Python lock is available.
- The current install command upgrades pip to the latest available release before installing the unconstrained requirements.

This is the primary reproducibility gap, identified and handed off to P1.03. It is not used to expand P1.02 scope; generating an unreviewed lock here would cross the next sub-phase boundary.

### 4.2 Packaging and interpreter declaration

No packaging metadata is tracked. The repository is currently run from its source checkout using `python main.py` or `streamlit run app.py`, not installed as a wheel. README declares Python 3.11 or newer, which is broader than the evidence-backed matrix above.

No `.python-version`, tox, nox, Dockerfile or dev-container declaration was found. CI is the only version matrix contract.

### 4.3 Environment configuration

`.env.example` documents optional feed credentials, SQLite path, HTTP timeout/retry/download limits and log level. It correctly states that no credential is required for offline scanning.

Source review of `config/settings.py` found:
- Values are read at module import time and converted to integers immediately.
- Invalid integer text can fail import before the CLI can provide a user-friendly configuration error.
- Numeric settings have no explicit positive/range validation in the Settings dataclass.
- The built-in .env parser is intentionally minimal: it handles simple KEY=VALUE lines, skips comments/blank lines and does not override existing process environment values. It is not a full dotenv implementation.
- Relative database paths are resolved against the repository root.

These are configuration robustness concerns; they do not invalidate the successful CI interpreter matrix. They should be addressed in the assigned input/configuration hardening sub-phase, with tests, rather than hidden in an environment audit.

## 5. Owner-machine verification

A hosted Windows CI runner is not the user's Windows installation. No evidence from the owner's own machine was available during this audit. The following remain **NOT VERIFIED**:
- Actual Windows version/build and architecture.
- Installed Python executable/version and launcher behavior.
- Virtual-environment creation and activation under the user's PowerShell policy.
- Clean dependency installation on the owner's machine.
- CLI smoke scan and SQLite initialization using that local interpreter.
- Any ignored local datasets, databases or model files.

The existing `scripts/phase1_windows_baseline.ps1` can collect a local baseline. Its successful execution on hosted CI must not be represented as an owner-machine run.

## 6. Findings and dispositions

| ID | Severity | Finding | Disposition |
|---|---|---|---|
| ENV-001 | P1 | README's "Python 3.11 or newer" exceeds the verified matrix; 3.14+ is untested and Windows 3.13 is untested. | Document the evidence-backed matrix; align public support wording in a documentation follow-up after owner validation. |
| ENV-002 | P1 | Requirements are broad/unpinned; no lock or constraints file exists. | Carry into P1.03 for dependency inventory, resolver review, lock generation and hash verification. |
| ENV-003 | P2 | No packaging metadata or declared installable-package contract exists. | Keep source-checkout execution as the current supported install model; assess packaging separately before introducing it. |
| ENV-004 | P2 | Environment integer values are parsed at import time without centralized range validation. | Carry into the later configuration/input-hardening sub-phase; add explicit invalid-config tests. |
| ENV-005 | P2 | Owner-local Windows clean-install and smoke-test evidence is absent. | Pending owner-machine execution; hosted CI is not a substitute. |
| ENV-006 | P2 | CI compatibility matrix is split across two workflows. | Preserve current coverage; consolidate only in the CI-hardening sub-phase with no coverage regression. |

## 7. Acceptance checklist

| Criterion | Result |
|---|---|
| Exact main commit and merged P1.01 baseline revalidated | PASS |
| CI Python/OS matrix inspected on exact main merge commit | PASS |
| Python support claim compared against actual CI coverage | PASS |
| Dependency manifests, lock files and packaging metadata inventoried | PASS |
| .env template and Settings loading behavior inspected | PASS |
| Owner-local Windows baseline collected | PENDING — requires execution on owner's machine |
| Dependency reproducibility gap documented and routed to P1.03 | PASS |
| Full P1.02 acceptance | **PENDING — owner-local Windows baseline and PR-head CI/review remain** |

## 8. Scope boundary

This audit does not change dependency versions, install new packages, train models, modify detector behavior, or alter Phase 2 governance. P1.03 owns dependency inventory and the reproducible lock strategy. Owner-local Windows verification requires evidence from the actual project machine.

Phase 2 remains NOT ACCEPTED and Phase 3 training remains unauthorized. No training or tuning was run.

## 9. Final disposition

P1.02 has established the tested Python/OS matrix, aligned the README support statement with that evidence, and routed dependency locking to P1.03. It is not marked ACCEPTED because owner-local Windows evidence and PR-head CI/review are still outstanding. Preserve this status until those requirements are satisfied; do not infer acceptance from green hosted CI.


## 10. Owner Windows and post-merge regression evidence addendum — 2026-12-28

This addendum preserves the original audit findings and records subsequent evidence without rewriting the historical audit baseline.

### Owner-controlled Windows baseline

The owner ran `scripts/phase1_windows_baseline.ps1 -RunTests` in the clean Windows checkout. The generated local report was retained on the owner's machine; its raw contents are not committed because it contains machine-specific paths/identity details.

- Windows build reported by the script: `Microsoft Windows NT 10.0.26300.0`.
- Python 3.12.10; pip 26.3.1; pytest 9.2.0.
- `python main.py --help`: exit 0.
- `python -m pip check`: exit 0; no broken requirements.
- Full test suite at baseline: **405 passed, 10 skipped**.
- No datasets downloaded and no models trained.
- Baseline report SHA-256: `B87C30AD0410B00765A7C658AD83D95947067881135D06B9FA3AC4AF7B89170A`.

The owner also ran a message scan. It completed using rules/evidence only; specialist model outputs were unavailable in the clean clone. This is not model-runtime validation and the resulting SAFE verdict must not be interpreted as proof that the message is safe.

### Fresh SQLite status regression and remediation

The first owner `python main.py status` on a clean database failed with `sqlite3.OperationalError: no such table: datasets`. Manual invocation of the existing `Repository().init()` created the expected 12 tables and allowed status to complete.

PR #44 added schema initialization to `cmd_status` and a subprocess regression test using a fresh temporary database through `DK_DB_PATH`. PR #44 was merged at `b28b105bff68fd689062fd0c637cf43bcb7e5e75`.

PR-head checks for `d772e2b3c57ae978913df36bb3a4b36e840fa269`:
- Python tests run 52316594151 — SUCCESS.
- Python tests run 52316594110 — SUCCESS.
- Phase 1 static dependency audit run 52316594053 — SUCCESS.
- Phase 2 controlled UCI evidence run 52316594089 — SUCCESS (not Phase 2 acceptance).

Merge-commit checks:
- Python tests run 52316961351 — SUCCESS.
- Python tests run 52316961329 — SUCCESS.
- Source ZIP build run 52316961394 — SUCCESS.
- Phase 2 controlled UCI evidence run 52316961338 — SUCCESS (not Phase 2 acceptance).

### Updated disposition

The owner-local Windows baseline and PR #44 CI evidence are now collected. The fresh-database status defect is fixed in main. However, PR #44 has no independent review submission in its discussion timeline. Therefore **P1.02 remains IN_PROGRESS / NOT ACCEPTED** until the required independent review is recorded and the owner confirms the merged fresh-database regression on the local checkout (the automated regression test passed in PR CI). Dependency locking and inventory remain P1.03 scope; P1.03 must not start before P1.02 acceptance.


## 11. Owner post-merge regression revalidation — 2026-12-28

The owner subsequently updated the Windows checkout to the latest `main` (including PR #45) and executed:

```powershell
git switch main
git pull origin main
python -m pytest -q tests/test_status_command.py
python main.py status
```

Observed results supplied from the owner terminal:
- `git pull origin main` fast-forwarded local `main` to the PR #45 evidence commit.
- Focused regression: **1 passed in 3.60 seconds**.
- `python main.py status`: completed successfully (exit 0) and emitted JSON showing all 12 SQLite tables with zero rows.
- Model artifacts remain absent; model metadata is not schema-compatible or runtime-ready. This status output is not model-runtime validation.

This closes the owner-local fresh-database regression requirement. PR #44 and PR #45 are merged. The current PR #44 review timeline was rechecked on 2026-12-28 and returned no submitted reviews. Therefore P1.02 remains **IN_PROGRESS / NOT ACCEPTED** pending a genuine independent GitHub review of PR #44. No self-review or automated check is counted as independent review. P1.03 remains gated until that review is recorded and the acceptance record is updated. Phase 2 remains not accepted; Phase 3 training remains unauthorized.


## 12. Independent review and proposed P1.02 acceptance — 2026-12-28

### 12.1 Independent review evidence

- Original pull request: [PR #44](https://github.com/vedantnagul-blip/digital-kavach/pull/44)
- Original PR head SHA: `d772e2b3c57ae978913df36bb3a4b36e840fa269`
- Independent reviewer: `saicharannagul-cpu`
- Review status: `APPROVED`
- Review submission timestamps: `2026-12-28T15:37:16Z`, `2026-12-28T15:39:20Z`, and `2026-12-28T15:47:35Z`
- Review comments: empty on the first approval; subsequent comments were "good all fixed" and "good all fixed."

The reviewer account differs from the PR author's account. The recorded approval is treated as independent review evidence. The comments are brief and are not represented as a detailed technical review.

### 12.2 Merged implementation and evidence PRs

The following P1.02 PRs are recorded as merged: [#43](https://github.com/vedantnagul-blip/digital-kavach/pull/43), [#44](https://github.com/vedantnagul-blip/digital-kavach/pull/44), [#45](https://github.com/vedantnagul-blip/digital-kavach/pull/45), [#46](https://github.com/vedantnagul-blip/digital-kavach/pull/46), [#47](https://github.com/vedantnagul-blip/digital-kavach/pull/47), and [#48](https://github.com/vedantnagul-blip/digital-kavach/pull/48).

### 12.3 Owner validation evidence

- Owner Windows baseline: Python 3.12.10, pip 26.3.1, pytest 9.2.0; 405 passed, 10 skipped.
- Owner post-merge fresh SQLite regression: 1 passed in 3.60 seconds.
- `python main.py status`: exit code 0; 12 SQLite tables reported.
- `python -m pip check`: exit code 0, no broken requirements.
- Windows baseline report SHA-256: `B87C30AD0410B00765A7C658AD83D95947067881135D06B9FA3AC4AF7B89170A`.

The owner baseline report was not committed because it contains machine-specific information. The full test suite result is the recorded baseline evidence; a new full-suite local run after the final P1.02 merges is not claimed here.

### 12.4 Limitations and non-claims

- The evidence does not establish that trained model artifacts are present or runtime-ready.
- Model metadata and artifact compatibility remain separate validation concerns.
- A rules/evidence-only scan is not model-runtime validation and does not prove an input is safe.
- This acceptance does not authorize dataset acquisition, model training, or Phase 2 acceptance.
- P1.03 dependency inventory and supply-chain work remains a separate sub-phase and must be performed on its own branch.

### 12.5 Final decision

**P1.02 — ACCEPTANCE EVIDENCE COMPLETE; FORMAL ACCEPTANCE PENDING PR #49 MERGE.** The evidence basis is the merged implementation/evidence PRs, owner validation evidence, and independent APPROVED review evidence for PR #44.

The acceptance record is submitted in documentation-only PR #49. P1.03 must not start until PR #49 is reviewed and merged into `main`.
