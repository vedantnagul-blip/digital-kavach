# Phase 2 final live revalidation report

**Revalidated:** 2026-12-26  
**Current main:** `f9f9ebb86df9b8061e253d1b3cdd8d1be55e02a6`  
**Dedicated work branch:** `phase2/complete-technical-governance-closure`  
**Reconciliation commit:** `d74b48c93ad8910243e94dccfbf539dbcfad5c3b`

## Pull request and branch facts

- PR #37: merged.
- PR #38: merged.
- PR #39: merged into main; merge commit `f9f9ebb86df9b8061e253d1b3cdd8d1be55e02a6`.
- PR #40: closed/merged into `phase2/run-validation-on-main-2026-12-26`, not directly into main; original head `2ba6a88e3e90a6edca272825f104edf471c0bc3a`; resulting branch merge commit `5f90ba657a6c145bd72617be1d7e904e45922398`.
- PR #40 contained 38 commits and 26 changed files. Its base was `d728a84fc2af9622857974b7b8e3ca0fdf687058`.
- The main branch was one commit ahead of PR #40's base; the closure branch was 38 commits ahead and one commit behind at initial comparison.
- A reconciliation merge commit was created with current main as first parent and the PR #40 merge result as second parent. The tree preserves the closure branch changes; current main was not modified directly.
- Reconciliation branch comparison against main: 40 commits ahead, 0 behind at branch creation.

## Existing technical implementation

PR #40 adds the fail-closed governance register validator, deterministic privacy-preserving SMS near-duplicate candidate generation, PhiUSIIL feature inventory export, disabled/empty production URL-only allowlist, review/legal/custody templates and regression tests.

## Fresh security finding

The Phase 2 workflow uploaded the entire `artifacts/phase2/` directory. A successful run (51984718885) produced artifact 17926037990, 32,657,496 bytes, containing the acquisition/audit output tree. The workflow code and public dataset sources expose a deterministic split seed and assignment algorithm; therefore the derived `protected_test` partition is reconstructable and cannot be treated as confidential.

The reconciliation branch replaces broad directory upload with an exact sanitized evidence allowlist. This reduces future artifact exposure but does **not** make the existing public-source partition confidential and does not prove historical artifact ACLs or download history.

## CI baseline

- Phase 2 run 51984718885 on the PR #40 merge result completed successfully. Its jobs include acquisition, governance closure generation, reproducibility and upload.
- This run is not a validation of the new reconciliation branch.
- The new branch must receive its own PR checks before any merge claim.

## Outstanding

- Current-main integration is pending PR review and merge.
- Actual dataset-backed full feature metadata inventory and URL-only parity remain to be validated from the acquired raw snapshot.
- Historical artifact access/revocation review remains outstanding.
- All five external governance approvals remain pending.
- Phase 3 training remains unauthorized.
