# PR #35 live revalidation — 2026-12-26

**Repository:** `vedantnagul-blip/digital-kavach`  
**Base branch:** `main`  
**Base SHA observed:** `ac933fd245c97dee933a2dae4450a703a51e5ff6`  
**Review branch:** `security/dependency-audit-remediation-2026-12-26`  
**Review SHA observed:** `e6cd0c7c1de9d84d67df65f2a254fc6abd75e02e`  
**PR:** [#35](https://github.com/vedantnagul-blip/digital-kavach/pull/35)  
**Captured:** 2026-12-26  
**Disposition:** **PARTIALLY COMPLETE — PHASE 1 BLOCKED**  
**Phase 2:** **NOT STARTED**

This is a live revalidation addendum. It does not replace or silently rewrite historical audit reports whose recorded main SHA predates the current main commit.

## 1. Repository and PR state

Live GitHub API inspection observed:
- Default branch: `main`.
- Main SHA: `ac933fd245c97dee933a2dae4450a703a51e5ff6`.
- PR #35 is open, targets `main`, and is not merged.
- PR #35 head SHA: `e6cd0c7c1de9d84d67df65f2a254fc6abd75e02e`.
- PR #35 contains three commits: removal of optional LightGBM from default requirements, a regression test, and the dependency remediation report.
- PR #34 is merged at main; this does not constitute Phase 1 acceptance.
- The repository has branches named for later phases. Branch names and closed PR states do not prove those phases are accepted. This review makes no changes to those branches.

## 2. PR #35 workflow evidence

### Python tests

Run [51967091269](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51967091269):
- `test (3.11)`: SUCCESS.
- `test (3.13)`: SUCCESS.

### Cross-platform test and baseline workflow

Run [51967091192](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51967091192):
- Python 3.11 / Ubuntu: SUCCESS.
- Python 3.12 / Ubuntu: SUCCESS.
- Python 3.11 / Windows: SUCCESS.
- Python 3.12 / Windows: SUCCESS.
- Runtime imports / SBOM / vulnerability audit job: FAILURE at the vulnerability audit step.
- The Windows CI baseline collector ran successfully on GitHub-hosted Windows runners. This is not evidence from the project owner's local Windows checkout.
- The Ubuntu matrix jobs correctly skipped Windows-only PowerShell baseline steps.

The test jobs passed; the overall workflow did not pass because the security audit failed.

### Static import audit

Run [51967091175](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51967091175):
- Static import audit job: SUCCESS.
- Graph artifact upload: SUCCESS.

### Runtime import, SBOM, and vulnerability audit

Run [51967091192](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51967091192), job `160673253503`:
- Project dependency installation: SUCCESS.
- Selected core runtime import smoke: SUCCESS.
- Audit-tool installation: SUCCESS.
- CycloneDX environment SBOM generation: SUCCESS.
- `pip-audit --requirement requirements.txt --format json --output reports/phase1/pip-audit.json`: FAILED with exit code 1.
- Scanner output: `Found 1 known vulnerability in 1 package`.
- Evidence artifact `phase1-runtime-supply-chain` uploaded as artifact ID `17919451995`.

The scanner was not disabled or suppressed. A security failure is not a passing security gate.

## 3. Dependency dispositions

### LightGBM

PR #35 removes LightGBM from the default `requirements.txt`. The project training implementation uses scikit-learn's `HistGradientBoostingClassifier` as an available candidate. The PR adds a regression test preventing a LightGBM declaration from returning to the default requirements.

This removes the package from the default declared installation. It does not patch LightGBM and does not make an independently installed vulnerable version safe. The latest test matrix passed after this change.

### Pillow

The live official GitHub advisory [GHSA-rr9w-vmjp-9cg9](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9), reviewed/updated 2026-12-22, still reports:
- Affected PyPI versions: `<= 13.0.0`.
- Patched versions: `None`.
- Severity: Moderate, CVSS 5.7.
- Vulnerable operation: ImageMath integer division/modulo for the `INT32_MIN / -1` and `INT32_MIN % -1` cases, reachable with crafted mode-I TIFF image data.

The live PR #35 pip-audit job confirms one unresolved vulnerability remains in the declared dependency environment. The available job log does not itself establish the package's exact dependency parent or whether the vulnerable ImageMath operation is reachable from application code. Those questions must not be guessed.

Disposition: **UNRESOLVED SECURITY FINDING — BLOCKS CLEAN DEPENDENCY AUDIT.** No fake version pin, ignore list, scanner suppression, or claim of safety is introduced.

## 4. Evidence boundaries and stale reports

Historical Phase 1 reports on `main` record earlier main SHAs (including `cdeb19c657b1f42ced09d609526edcf327006e3f`). They must not be represented as reports generated against the current main SHA `ac933fd245c97dee933a2dae4450a703a51e5ff6`.

The static graph report currently in main records 103 modules, 266 internal edges, 13 external import roots and zero detected dynamic import sites. That report was generated against an earlier source tree and lists LightGBM among external import roots. The PR #35 tree removes LightGBM from requirements; the graph must be regenerated against the exact PR head before those older graph metrics are reused as current evidence.

The selected-module runtime smoke is not a full import of all project modules and is not a complete application execution test.

## 5. Remaining mandatory Phase 1 blockers

1. **Pillow advisory:** the current pip-audit job fails on one known vulnerability; the official GitHub advisory lists no patched version.
2. **Canonical requirements:** the current tracked tree does not contain the authoritative DK-001 through DK-060 source document. No canonical requirement wording or traceability rows may be invented.
3. **Engineering dimension catalogue:** the current tracked tree does not contain the authoritative 340+ dimension catalogue. No catalogue entries may be reconstructed or fabricated.
4. **Owner-local Windows baseline:** GitHub-hosted Windows baseline jobs passed, but a baseline from the owner's actual checkout is still required. Run ` .\scripts\phase1_windows_baseline.ps1 -RunTests` from the project root and review the generated JSON for private paths or secrets before sharing it.
5. **Dataset provenance and licensing:** the existing inventory records metadata and historical collection evidence, but raw source archives are absent from tracked raw/processed/external directories and several dataset rights remain unresolved. No independent human-reviewed Indian-language validation corpus is present.
6. **Model provenance:** three metadata JSON files are tracked, but no executable `.joblib` model artifacts are tracked. Metadata is not model artifact/readiness evidence.
7. **Final current-commit evidence:** regenerate the import graph, SBOM, vulnerability audit, and final test evidence for the final reviewed commit; do not reuse artifacts generated from an older SHA without documenting their scope.

## 6. Final decision

**Phase 1: BLOCKED — NOT ACCEPTED.**

The PR #35 test matrix and static import audit pass. The runtime import smoke and SBOM generation pass. The dependency vulnerability audit fails on one remaining known Pillow advisory. Mandatory owner-supplied canonical acceptance inputs and local Windows evidence are also missing.

**Phase 2: NOT STARTED.**  
No Phase 2 implementation is included in this addendum.  
PR #35 remains unmerged; no changes are made to `main`.
