# Phase 1 — complete branch and pull-request inventory

**Comparison base:** `main` at `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**Captured:** 2026-12-26  
**Scope:** GitHub branch enumeration, main-vs-branch commit comparisons, all pull-request metadata and changed-file lists.

## Branch comparison

GitHub branch search was paginated to completion. At capture there were 31 pre-existing branch refs; the Phase 1 execution branch below was then created, making 32 refs.

| Branch | Ahead of main | Behind main | Compare status |
|---|---:|---:|---|
| `main` | 0 | 0 | identical |
| `arena/acc87a2a-digital-kavach` | 2 | 255 | diverged |
| `audit/phase1-current-main-2026-12-26` | 0 | 3 | behind |
| `audit/phase1-static-graph-ci-2026-12-26` | 0 | 6 | behind |
| `audit/phase-1-baseline-2026-12-26` | 0 | 19 | behind |
| `audit/phase-1-complete-acceptance-2026-12-26` | 0 | 10 | behind |
| `audit/phase-1-followup-2026-12-26` | 0 | 8 | behind |
| `audit/phase-1-revalidation-2026-12-26` | 0 | 17 | behind |
| `docs/algorithm-inventory-audit` | 0 | 70 | behind |
| `feature/four-model-architecture` | 0 | 22 | behind |
| `feature/rules-json-pattern-generalization` | 0 | 91 | behind |
| `feature/streamlit-scanner-ui` | 0 | 81 | behind |
| `improve/production-readiness-foundation` | 28 | 255 | diverged |
| `phase-1/reconciled-foundation` | 0 | 210 | behind |
| `phase-3/advanced-detection-model-improvement` | 42 | 254 | diverged |
| `phase-4/detection-engine-integration` | 47 | 254 | diverged |
| `phase-4/reconciled-main` | 1 | 253 | diverged |
| `phase-5/reconciled-main` | 1 | 252 | diverged |
| `phase-5/threat-intelligence-data-quality` | 64 | 254 | diverged |
| `phase-6/dataset-audit` | 0 | 251 | behind |
| `phase-6/message-model` | 68 | 251 | diverged |
| `phase-7/production-hardening` | 0 | 105 | behind |
| `phase-7/windows-acceptance` | 0 | 180 | behind |
| `phase-8/auxiliary-dataset-governance` | 25 | 156 | diverged |
| `phase-8/independent-url-benchmark-audit` | 12 | 157 | diverged |
| `phase-8/model-evaluation-hardening` | 26 | 156 | diverged |
| `phase-8/temporal-url-audit-mainline` | 5 | 242 | diverged |
| `phase-8/temporal-url-benchmark` | 22 | 157 | diverged |
| `release/production-readiness-and-package` | 0 | 99 | behind |
| `repair/verdict-engine-regressions` | 0 | 238 | behind |
| `audit/phase1-acceptance-final-2026-12-26` | 5 | 0 | ahead (this PR) |

**Interpretation:** several older implementation branches are substantially diverged. Do not merge them wholesale. Their PRs may have been merged through later reconciled branches; branch ancestry alone is not feature acceptance. The open Arena PR #1 is 2 commits ahead and 255 behind, with overlapping changes to detection, scoring, knowledge base and tests; it needs selective review, not a blind merge.

## Pull-request inventory

GitHub returned all PRs #1–#32. Every PR's changed-file list was fetched. “Merged” means GitHub reported a merge timestamp; closed-but-unmerged PRs are explicitly distinguished.

| PR | GitHub state | Base ← head | Title / inspected change scope |
|---:|---|---|---|
| 1 | OPEN, unmerged | main ← arena branch | Offline detection/regression changes across brand/domain/message/URL detectors, risk engine, KB, CLI and tests; diverged 2 ahead / 255 behind. |
| 2 | CLOSED, MERGED | main ← production-foundation | CI workflow, detector fixes, system docs and tests. |
| 3 | CLOSED, MERGED | main ← phase-3 | Database, message detector, model prediction/training, cleaning and evaluation tests. |
| 4 | CLOSED, UNMERGED | main ← phase-4 detection | Phase 4 detector/risk integration, model/training changes and tests; superseded/reconciled work exists in PR #6. |
| 5 | CLOSED, UNMERGED, DRAFT | phase-4 detection ← phase-5 threat-intel | Threat-intelligence ingestion/quality modules, collection/update scripts, docs and tests; reconciled work exists in PR #7. |
| 6 | CLOSED, MERGED | main ← phase-4 reconciled | Risk-engine integration and Phase 4 regression tests. |
| 7 | CLOSED, MERGED | main ← phase-5 reconciled | Threat-intelligence ingestion/quality, scripts, docs and tests. |
| 8 | CLOSED, MERGED | main ← phase-6 message-model | Synthetic message corpora, dataset audit, model training/evaluation, training workflow and tests. |
| 9 | CLOSED, MERGED | main ← phase-7 hardening | Health/monitoring, model release/rollback, backup/restore, validation scripts, operational docs and tests. |
| 10 | CLOSED, MERGED | phase-7 hardening ← phase-8 model-evaluation | Model evaluation/class mapping, training and regression tests. |
| 11 | CLOSED, MERGED | phase-8 model-evaluation ← phase-8 auxiliary | Auxiliary dataset registry, temporal URL audit script, workflow, docs and tests. |
| 12 | CLOSED, MERGED | phase-7 hardening ← phase-7 Windows acceptance | Windows acceptance PowerShell script, docs and CI changes. |
| 13 | CLOSED, UNMERGED | phase-8 auxiliary ← phase-8 independent URL | Earlier temporal URL audit variant; superseded by later merged benchmark work. |
| 14 | CLOSED, MERGED | phase-8 auxiliary ← phase-8 temporal benchmark | Temporal URL audit script, workflow, validation template, docs and tests. |
| 15 | CLOSED, MERGED | main ← phase-1 reconciled foundation | Detection safety, URL/message regressions, input limits and reconciliation tests. |
| 16 | CLOSED, MERGED | main ← verdict repair | Risk-engine verdict consistency and regression tests. |
| 17 | CLOSED, MERGED | main ← verdict repair | User-reported message cases and detector/verdict regression tests. |
| 18 | CLOSED, MERGED | main ← temporal URL audit mainline | Temporal URL benchmark workflow/script/docs/tests. |
| 19 | CLOSED, MERGED | main ← release/package | Source ZIP workflow, release-readiness docs and removal of a generated DB journal. |
| 20 | CLOSED, MERGED | main ← rules integration | Imported-rule engine, large JSON rule catalogue, integration report and tests. |
| 21 | CLOSED, MERGED | main ← rules generalization | Generalized bank-revalidation patterns, evidence caps and tests. |
| 22 | CLOSED, MERGED | main ← Streamlit UI | Streamlit application, UI docs, dependency and tests. |
| 23 | CLOSED, MERGED | main ← algorithm inventory | Algorithm inventory/gaps, detection pipeline, knowledge-base and model docs. |
| 24 | CLOSED, MERGED | main ← four-model architecture | Four specialist models, evidence aggregation, feature/training changes, workflow and tests. |
| 25 | CLOSED, MERGED | main ← four-model architecture | URL path-token verdict regression fix and test. |
| 26 | CLOSED, MERGED | main ← Phase 1 baseline | Initial source-backed baseline audit report. |
| 27 | CLOSED, MERGED | main ← Phase 1 revalidation | Baseline revalidation addendum. |
| 28 | CLOSED, MERGED | main ← Phase 1 execution utilities | Windows baseline collector, AST import graph generator and execution status. |
| 29 | CLOSED, MERGED | main ← Phase 1 follow-up | Corrected Phase 1 status after PR #28 merge. |
| 30 | CLOSED, MERGED | main ← Phase 1 static graph CI | Static import graph workflow and artifact retention. |
| 31 | CLOSED, MERGED | main ← current-main audit | Current-main revalidation, unresolved import target fix and regression tests. |
| 32 | OPEN, DRAFT, UNMERGED | main ← this execution branch | Current Phase 1 acceptance report, gap register, ADRs, migration plan and graph-trigger workflow refinement. |

## Review conclusions

1. Merged PRs are part of current main ancestry; their branch names and historic test runs do not independently prove the current mainline passes a phase gate.
2. PRs #4, #5 and #13 are closed without merge. Their later reconciled equivalents (#6, #7 and #14 respectively) are merged. Do not revive their stale heads.
3. PR #1 remains open and highly diverged; preserve its potentially useful changes for selective future comparison only.
4. Historical Phase 3–8 branches are not automatically accepted. Current main must be judged from its own source and current evidence.
5. This inventory records metadata, changed-file scopes and main-relative ancestry. It is not a complete semantic review of every historical line of every PR, nor a substitute for phase-specific test/evaluation evidence.
6. The new Phase 1 branch is isolated; no main ref was changed by this work.


## Post-capture refresh — PRs #33 and #34

The original inventory above was captured before the subsequent Phase 1 follow-up PRs. A current GitHub API refresh on 2026-12-26 found:

- PR #32: closed and merged; head `b53075dec9efad0b71514ffde92dcba54cc3997e`.
- PR #33: closed and merged; head `559a09604e8266271d9d63bde62b5ca9e4ddbe50`.
- PR #34: open, unmerged; head branch `audit/phase1-final-blocker-remediation-2026-12-26`; current head `4300638b88f3e08b66d0ab556d8cb987e774d663`; base `main` at `381fef9bf65dbf730b08aef309f1c21d7cc101a1`.

PR #34 adds Phase 1 audit tooling, Windows baseline CI execution, runtime import/SBOM checks, a manual-only training workflow trigger and updated blocker reports. It remains **not a Phase 1 acceptance claim**. Its known dependency advisories and owner/local evidence blockers remain open. The `main` ref remained `381fef9bf65dbf730b08aef309f1c21d7cc101a1` during this refresh; no changes were pushed to main by PR #34.

The prior branch/PR table is retained as a dated snapshot rather than silently rewritten. The current follow-up above supersedes its PR count and state for PRs #32–#34.
