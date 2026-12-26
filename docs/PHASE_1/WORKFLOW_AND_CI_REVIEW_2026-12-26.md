# Phase 1 — workflow and CI review

**Audited main:** `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**Tracked workflows:** 6  
**Scope:** All six workflow YAML files were fetched and inspected. Recent GitHub Actions run records were checked, including the 100 most recent repository runs.

## Workflow inventory

| Workflow | Trigger and execution | Review result |
|---|---|---|
| `phase1-static-audit.yml` | Pull requests changing Python/audit paths (and, on this execution branch, Phase 1 audit docs) or manual dispatch. Generates AST import/dependency reports, fails on parse errors, uploads graph artifact. | Phase 1 evidence workflow. Current branch run passed; artifact retained. It does not prove runtime imports or a complete SBOM. |
| `python-tests.yml` | Push and pull request to main; Ubuntu, Python 3.11 and 3.13; installs requirements, compiles source, runs `pytest -q`. | Useful fast CI. Overlaps with the broader `tests.yml` workflow by design/matrix scope; both can run on the same PR. |
| `tests.yml` | Push to main and selected improve/phase/release branches; pull requests to main and selected phase branches; manual dispatch. Ubuntu + Windows, Python 3.11 and 3.12; runs `pytest -q tests`, dataset audit, and parses both the Phase 7 operational script and Phase 1 Windows baseline collector on Windows (updated in this execution branch). | Stronger OS coverage. The PowerShell step parses both scripts; it does not execute the operator's local Phase 1 baseline. |
| `source-package.yml` | Push to main/release branches or manual dispatch. Builds a ZIP using `git archive`, emits SHA-256 and manifest; explicitly excludes local model binaries, databases, private data and secrets. | Packaging evidence only, not release or production certification. No pull-request package run is configured. |
| `temporal-url-benchmark.yml` | Manual dispatch with dataset path, validation/test UTC cutoffs and minimum class count. Runs temporal validation audit and uploads report. | No current benchmark dataset is committed; manual workflow is not evidence of a completed independent benchmark. |
| `train-models.yml` | Push to `phase-6/**` and `phase-8/**`, or manual dispatch. Collects public datasets/feeds, cleans data, audits, trains, updates intelligence DB and uploads artifacts. | High-impact side-effect workflow. A push to those branch patterns can trigger collection/training without a separate manual approval step. No such training/temporal workflow run appears in the 100 most recent run records inspected. Do not trigger it during Phase 1. |

## Test evidence

### Current main

For audited main SHA `cdeb19c657b1f42ced09d609526edcf327006e3f`:
- Python tests [run 51961752299](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51961752299): Python 3.11 and 3.13 passed dependency install, compileall and regression tests.
- Cross-platform Python tests [run 51961752260](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51961752260): Ubuntu/Windows, Python 3.11/3.12 passed complete available test suite and dataset audit; Windows PowerShell parser step passed.
- Source package [run 51961752287](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51961752287): success.

### Phase 1 execution branch

- Static import audit [run 51962709261](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962709261): success on execution branch commit `b53075dec9efad0b71514ffde92dcba54cc3997e`; generated and uploaded graph artifact.
- On branch commit `b53075dec9efad0b71514ffde92dcba54cc3997e`, Python test run [51962709255](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962709255) passed both Python 3.11 and 3.13 compile/regression jobs. Cross-platform run [51962709329](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962709329) passed Ubuntu and Windows on Python 3.11 and 3.12, including the complete available suite, dataset audit, and Windows PowerShell parser. These results apply to the PR #32 head SHA, not the later follow-up documentation-only commits proposed in PR #33.

### Limits

- CI is GitHub-hosted; it cannot inspect ignored files or the actual operator Windows environment.
- A parser pass is not a PowerShell operational run.
- No model artifact load/readiness check or training run is established by these test workflows.
- Green unit/regression tests do not establish fraud-detection precision/recall on representative independent data.
- No lockfile/SBOM or dependency vulnerability audit is provided by these workflows.

## Phase 1 recommendations (not applied beyond audit trigger)

1. Keep training/collection workflows disabled until the relevant phase is explicitly authorized; consider replacing branch-push training with a protected manual dispatch and approval gate.
2. Clarify ownership and required-check status of the two Python-test workflows; preserve their distinct OS/Python coverage until equivalence is proven.
3. Add a pull-request package-build check if package correctness is a release gate.
4. Keep temporal benchmark manual until a reviewed independent dataset and provenance approval exist.
5. Do not interpret CI green as local Windows acceptance or model readiness.

## Gate result

**Workflow enumeration and source review: PASS.**  
**Recent CI evidence inspection: PASS for the cited commits.**  
**Training-workflow governance, lock/SBOM, vulnerability scanning and operator Windows execution: PARTIAL / BLOCKED.**

No training, dataset acquisition or temporal benchmark was started by this Phase 1 execution.
