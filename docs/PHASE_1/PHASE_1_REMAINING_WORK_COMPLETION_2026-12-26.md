# Phase 1 — remaining work completion and latest evidence

**Repository:** `vedantnagul-blip/digital-kavach`  
**Branch:** `audit/phase1-final-blocker-remediation-2026-12-26`  
**PR:** [#34](https://github.com/vedantnagul-blip/digital-kavach/pull/34)  
**Head at capture:** `1ab3919ed23037f907eefd527d3226ecbb8c0785`  
**Main at capture:** `381fef9bf65dbf730b08aef309f1c21d7cc101a1`  
**Disposition:** **BLOCKED — NOT ACCEPTED**  
**Phase 2:** **NOT STARTED**

## Work completed on the audit branch

1. Corrected the Windows baseline collector to use `python -m pip check` instead of the nonexistent `main.py check-env` command.
2. Made baseline test-run exit behaviour explicit and avoided running the full test suite twice in the Windows CI job.
3. Fixed repeatability of database integration tests: an empty SQLite file is not considered a populated intelligence database. The precondition checks expected tables using a read-only connection; a regression test covers the empty database.
4. Corrected the runtime import smoke script's repository-root path handling.
5. Added clean-CI runtime import smoke, CycloneDX SBOM and pip-audit evidence generation.
6. Executed the Phase 1 baseline collector on GitHub-hosted Windows runners and retained JSON artifacts for Python 3.11 and 3.12.
7. Disabled automatic push-triggered dataset collection/training in `.github/workflows/train-models.yml`. It now requires explicit `workflow_dispatch`. Added a regression test preventing push/schedule triggers from silently returning.
8. Recorded two dependency advisories without suppressing or misrepresenting them.

## Latest verified checks

| Check | Evidence | Result |
|---|---|---|
| Python 3.11 tests | [run 51965142945](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142945) | PASS — 330 passed, 10 skipped |
| Python 3.13 tests | [run 51965142945](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142945) | PASS — 330 passed, 10 skipped |
| Ubuntu + Windows matrix, Python 3.11/3.12 | [run 51965142878](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142878) | Four OS/version test jobs PASS |
| Static import graph | [run 51965142881](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142881) | PASS |
| Runtime import smoke | [run 51965142878](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142878) | 16/16 selected core modules imported |
| CycloneDX SBOM | Artifact in run 51965142878 | Generated and uploaded |
| pip-audit | [run 51965142878](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965142878) | FAIL — two known advisories |
| Hosted Windows baseline | Artifacts 17918876875 and 17918767308 | Collector executed; not equivalent to local operator baseline |

The static graph contains 104 modules, 266 internal import edges, 13 external import roots, one dynamic import site, zero unresolved project imports, zero parse errors and zero detected cycle components. The 266 edges have **not** been individually semantically dispositioned; this remains PARTIAL.

## Dependency vulnerability disposition

The resolved environment includes:
- Pillow 13.0.0 — CVE-2026-137940.
- LightGBM 4.7.0 — CVE-2026-92786.

The audit source returned no fixed versions at capture time. The specific vulnerable operations and application reachability have not been proven. Pillow is transitive; LightGBM is an optional training candidate. Neither dependency was silently removed, downgraded or ignored. The vulnerability gate remains FAIL until a tested mitigation, compatible fixed release, or explicit owner-approved risk disposition is documented. The workflow must continue to surface findings.

## Remaining mandatory blockers

| Requirement | Status | Exact missing evidence |
|---|---|---|
| Original DK-001–DK-060 register | BLOCKED | Canonical original document and exact wording from the project owner |
| Authoritative 340+ engineering dimensions | BLOCKED | Stable IDs, definitions and acceptance criteria from the authoritative catalogue |
| Actual local Windows baseline | BLOCKED | Collector JSON from the user's own Windows checkout, including local ignored files/environment |
| Complete import/dependency review | PARTIAL | Individual semantic disposition for all 266 edges; optional/platform/CLI import coverage; package-purpose decisions; vulnerability remediation/risk disposition |
| Dataset provenance/licence approval | PARTIAL / Phase 2 prerequisite | Raw source bytes, verifiable row-level lineage, current licence decisions and protected independent corpus |
| Runtime P0/P1 defects | OPEN / assigned to later implementation phases | Typed inference outcomes, public input boundary, model readiness and end-to-end verdict contract require their own implementation/test phases; Phase 1 audit does not silently change detection runtime |

## Phase boundary and acceptance decision

No datasets were downloaded, no model was trained, and no detection runtime behaviour was changed by this Phase 1 work. The training workflow is now manual-only, but a manual dispatch must not be used until the dataset and model phase gates are approved.

**Phase 1 remains BLOCKED — NOT ACCEPTED.** This branch contains all work that can be completed without inventing owner requirements, accessing the user's local machine, or starting Phase 2. Do not merge as a Phase 1 acceptance claim. The remaining evidence must be supplied or resolved and then revalidated.


## Final regression revalidation after workflow guard

The workflow guard regression test was added in commit `1cbb526652f441770ea86da46d141e7498792307`. Python regression workflow [run 51965789119](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965789119) completed successfully on Python 3.11 and 3.13; both jobs report **331 passed, 10 skipped**. Static graph workflow [run 51965789112](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51965789112) completed successfully. A later cross-platform workflow attempt was cancelled by concurrency after subsequent branch commits; the prior cross-platform run 51965142878 had all four Ubuntu/Windows Python 3.11/3.12 test jobs pass, but that run predates the final manual-trigger regression test. The final guard test itself passed on Python 3.11 and 3.13.

The supply-chain scan remains unresolved as recorded above. A CI cancellation is not counted as a pass.
