# Phase 1 — final blocker disposition and latest-main revalidation

**Current main SHA:** `381fef9bf65dbf730b08aef309f1c21d7cc101a1`  
**Execution branch:** `audit/phase1-final-blocker-remediation-2026-12-26`  
**Follow-up PR:** [#34](https://github.com/vedantnagul-blip/digital-kavach/pull/34), draft/unmerged at report capture.  
**Previous Phase 1 PR #33:** merged at `381fef9bf65dbf730b08aef309f1c21d7cc101a1` on 2026-12-26 14:49:20 UTC.  
**Decision:** Phase 1 remains **BLOCKED — NOT ACCEPTED**. Phase 2 remains **BLOCKED — NOT STARTED**.

## 1. Current main re-inventory

The complete recursive Git tree for current main was fetched after PR #33 merged.

| Measure | Current main |
|---|---:|
| Tracked blobs | 198 |
| Python source files | 103 |
| Python test files | 40 |
| Markdown/text docs under docs/ | 36 |
| GitHub Actions workflows | 6 |
| Tracked .joblib artifacts | 0 |
| Tracked model metadata JSON files | 3 |

Current main is `381fef9bf65dbf730b08aef309f1c21d7cc101a1`. The latest merge event for PR #33 is documented by GitHub at 2026-12-26 14:49:20 UTC. PR #33 was merged by the repository owner; this audit did not invoke a merge operation.

## 2. Exact original DK-001–DK-060 register

**Status: BLOCKED — canonical source unavailable.**

The repository's current tracked tree, earlier audited branches and pull-request artifacts had already been searched in the previous Phase 1 inventory. A new GitHub code search for `DK-001 DK-060` returned no results. The user's Library was also searched for the exact canonical register and a 60-item requirement source; the search returned unrelated study files and old presentation notes, not the authoritative register.

No replacement register has been fabricated. The existing `docs/MASTER_GAP_REGISTER.md` is explicitly a source-backed gap register, not the original DK register.

**Exact evidence needed:** the original source file/document or a stable authoritative URL, including its version/date and all 60 exact requirement statements. A screenshot or partial excerpt is not enough to prove completeness.

## 3. 340+ engineering dimension catalogue

**Status: BLOCKED — authoritative catalogue unavailable.**

No stable-ID catalogue with definitions and acceptance criteria was found in the current repository evidence or Library search. Creating 340 rows from generic software-engineering categories would invent the required audit scope and falsely imply traceability.

**Exact evidence needed:** the approved dimension catalogue with stable IDs, dimension definitions, applicability rules and acceptance criteria. If no such source ever existed, the owner must explicitly approve a new governed catalogue as a new requirement baseline; it must not be represented as an original artifact.

## 4. Local Windows baseline and ignored files

**Status: BLOCKED — operator-machine execution required.**

The collector is committed at `scripts/phase1_windows_baseline.ps1`. It captures Windows/Python/pip/pytest versions, CLI help, pip dependency-consistency output, model artifact and metadata hashes, SQLite file hashes, raw/processed/external file metadata, and optionally the full test run. It does not download datasets, train models, open SQLite databases or modify model/data files. The earlier unsupported `main.py check-env` invocation was replaced with the valid `python -m pip check` command.

PR #34 additionally executes the collector on GitHub-hosted Windows runners and preserves a CI-runner JSON artifact. The first attempt exposed a test repeatability issue: CI had already run the suite, then the collector ran it a second time; the first run left an empty SQLite file and two DB tests treated it as a populated database. The fix makes DB integration tests inspect the schema read-only before running and adds an empty-database regression test. CI now executes the collector without rerunning the test suite. This validates the collector on a clean hosted Windows environment, but it cannot see the operator's local checkout, ignored files, virtual environment, local databases, model binaries, or environment variables. The hosted runner report is not a substitute for the user's local baseline.

**Exact evidence needed:** run from the actual Python project root on the user's Windows machine:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\phase1_windows_baseline.ps1 -RunTests
```

Review the generated `reports/phase1/local_windows_baseline.json` for local paths/secrets before sharing it. Do not upload raw datasets, credentials, OTPs, passwords, or private database contents.

## 5. Runtime importability and dependency/SBOM review

**Status: PARTIAL / FAILING — smoke-test and SBOM generation succeeded in the first completed run; the initial smoke-script path defect was corrected; the latest rerun is pending. The vulnerability audit found two advisories and correctly failed.**

PR #34 adds:
- `scripts/phase1_runtime_import_smoke.py`, which imports 16 explicitly selected core runtime modules in a clean CI environment without model deserialization, DB connections, migrations, network access, collection or training.
- A CI job in `.github/workflows/tests.yml` to run that smoke test, generate a CycloneDX SBOM from `requirements.txt`, run `pip-audit`, and retain generated reports as a workflow artifact.

This is a bounded check. It does not prove every optional, plugin, CLI or platform-specific import path, nor does the environment SBOM inventory ignored local artifacts. The first import smoke invocation failed because running a script from the scripts directory did not place the repository root on sys.path; this root cause was fixed by explicitly adding the repository root, and a corrected CI rerun is pending. The first run's SBOM generation succeeded. pip-audit found two known advisories: Pillow 13.0.0 — CVE-2026-137940 (GHSA-rr9w-vmjp-9cg9), and LightGBM 4.7.0 — CVE-2026-92786 (GHSA-fhjh-xqqj-cjf5). No fixed versions were returned by the advisory source at capture time. The reported exploit conditions are specific to ImageMath integer divide/modulo on crafted mode-I image data for Pillow, and malicious text-model parsing during LightGBM SHAP feature-contribution prediction. Reachability through the application was not established. Pillow is transitive in the resolved environment; LightGBM is optional in requirements. Do not claim these are exploitable through Digital Kavach without a path analysis. The 266 static import edges still require semantic review. The five declared packages without direct static import roots (dnspython, python-whois, pydantic, seaborn, imbalanced-learn) remain a review queue, not proof of unused dependencies.

**Acceptance evidence needed:** successful corrected CI runtime smoke on supported Python versions, retained resolved-environment SBOM, triage of the two known advisories, package-purpose review and a documented disposition for all five packages. The current vulnerability gate cannot pass while the two findings remain unresolved; because the scanner reported no fixed versions, mitigation/removal decisions require a tested compatibility review and explicit owner risk acceptance if upstream fixes are unavailable.

## 6. Dataset provenance and licensing

**Status: PARTIAL — Phase 2 gate, not safe to close in Phase 1.**

The repository metadata and historical reports were inventoried in `docs/PHASE_1/DATASET_PROVENANCE_INVENTORY_2026-12-26.md`. Current tracked raw/processed/external directories contain placeholders, historical source hashes cannot be recomputed against absent files, row-level lineage is unavailable, some exact source licences/AI-training rights remain unresolved, and no independent human-reviewed Indian-language validation corpus is present.

Acquiring data, making new legal-use decisions, creating row-level manifests and approving a protected validation corpus are Phase 2 activities. Doing them now would violate the explicit phase gate. The evidence required to close this item belongs to Phase 2 and is not claimed complete here.

## 7. Runtime P0/P1 defects

**Status: OPEN — deliberately not changed in Phase 1.**

Current-main source hashes were re-fetched and still match the audited runtime implementation:

| Finding | Source | Status |
|---|---|---|
| Missing-model and inference exceptions can become zero scores | `models/prediction.py` | CONFIRMED P0 |
| Public scan input validation may escape typed result boundary | `detection/risk_engine.py` | CONFIRMED P1 |
| Health check does not establish executable model readiness | `scripts/healthcheck.py` | CONFIRMED P1 |
| Requested uncertainty/error verdict contract is incomplete end-to-end | `detection/__init__.py`, `detection/evidence_aggregator.py` and consumers | CONFIRMED P1 |
| No tracked executable model binaries; local ignored artifacts unknown | `models/saved/` | CONFIRMED / LOCAL INVENTORY BLOCKED |

These are implementation defects, but their fixes require later implementation phases (inference contract, scan API boundary, model readiness, and verdict/persistence migration). Changing them in an audit-only Phase 1 would cross the agreed phase boundary. They remain release blockers and must be fixed with regression tests in their assigned implementation phases before production acceptance.

## 8. Current Phase 1 disposition

| Requirement | Status | What remains |
|---|---|---|
| Exact original DK-001–DK-060 register | BLOCKED | Owner-provided canonical source/version |
| 340+ dimension catalogue | BLOCKED | Authoritative catalogue or explicit approval of a new baseline |
| Local Windows baseline | BLOCKED | Actual operator-machine run and reviewed JSON |
| Runtime importability / dependency review | PARTIAL / FAILING | Corrected smoke-test CI, 266-edge semantic review, two unresolved dependency advisories (Pillow CVE-2026-137940; LightGBM CVE-2026-92786), five package-purpose dispositions |
| Dataset provenance/licence approval | PARTIAL | Phase 2 source rights, raw artifacts, row lineage and independent validation evidence |
| Runtime P0/P1 defects | OPEN | Fix in assigned implementation phases with regression evidence |

## 9. Explicit phase boundary

No Phase 2 acquisition, training, model replacement, detector runtime redesign or deployment has been performed by this branch. No user data or local database has been changed. Main was not modified by PR #34.

**Final decision: Phase 1 BLOCKED — NOT ACCEPTED. Phase 2 BLOCKED — NOT STARTED.**


## 10. Phase 1 implementation defects safely corrected on the audit branch

- Replaced the baseline collector's unsupported `main.py check-env` call with `python -m pip check`.
- Made the collector's process exit code explicit: a requested failing test run is returned as failure; a successful metadata-only collection exits successfully.
- Avoided running the complete test suite twice in the same Windows CI job.
- Fixed the DB integration-test precondition: an existing but empty/uninitialized SQLite file is not treated as a populated intelligence database. The schema check opens the file read-only and a regression test covers the empty-file case.

These changes are limited to Phase 1 audit tooling and test reliability. They do not change scam detection runtime behaviour. Latest cross-platform CI is pending at report capture.
