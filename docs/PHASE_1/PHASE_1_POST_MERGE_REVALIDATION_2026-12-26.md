# Phase 1 — post-PR #32 current-main revalidation

**Current main:** `71fd18fa71a43d8d48aaa3f3e4a1b80fb6ea6eea`  
**Previous audited base:** `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**PR #32:** merged at `71fd18fa71a43d8d48aaa3f3e4a1b80fb6ea6eea` on 2026-12-26.  
**Follow-up audit branch:** `audit/phase1-acceptance-final-2026-12-26`  
**Follow-up PR:** #33, draft and unmerged at capture.  
**Disposition:** Phase 1 **BLOCKED — NOT ACCEPTED**; Phase 2 **BLOCKED — NOT STARTED**.

## 1. Current-main inventory after PR #32

A fresh recursive tree was fetched from main after the PR #32 merge.

| Measure | Current main |
|---|---:|
| Tracked blob files | 195 |
| Python source files | 103 |
| Python test files | 40 |
| Markdown/text docs under `docs/` | 33 |
| GitHub Actions workflows | 6 |
| Tracked `.joblib` artifacts | 0 |
| Tracked model metadata JSON files | 3 |

The tree is complete and non-truncated. The only source/runtime code paths were unchanged by PR #32; it merged documentation and the Phase 1 workflow-trigger refinement.

## 2. Runtime source revalidation

The following current-main blob hashes were re-fetched after PR #32 and are unchanged from the previous current-main audit:

| File | Current blob SHA |
|---|---|
| `models/prediction.py` | `a24a1d1fa0d6e453f172a6b390061dba45309a10` |
| `detection/risk_engine.py` | `d9a4fe51d9fb99445f0e43e203a19c0c071aef50` |
| `scripts/healthcheck.py` | `f0de093e7c614745458c63337d98a19cbc1a48d6` |
| `detection/__init__.py` | `cb7b20e02da8c7e8ff7f4130b5a194bd70f76534` |
| `detection/evidence_aggregator.py` | `bc3d9ca57e38d35e10693dbcc8521ffeb0c6cdd7` |
| `datasets/registry.py` | `315f057c970bba00d7c81788dec0cd188051587c` |
| `data/README.md` | `2b8114ff41036d97ae02d32adbe6dafdfa04939f` (Phase 1 tracked-tree clarification now merged) |

The six previously identified material runtime findings therefore remain present at this post-merge main SHA: inference failure-to-zero, public invalid-input boundary, metadata-only model readiness, incomplete end-to-end verdict states, no tracked model binaries, and dataset acquisition/provenance limits.

## 3. PR #32 merge event and scope

GitHub reports PR #32 merged by the repository owner account at 2026-12-26 14:43:38Z. The merge commit is `71fd18fa71a43d8d48aaa3f3e4a1b80fb6ea6eea`. Its merged diff contains eight files: the Phase 1 static-audit workflow trigger refinement, architecture decisions, migration plan, master gap register, Phase 1 final acceptance report, branch/PR inventory, dependency graph review and data README clarification.

The follow-up dataset/workflow inventories and the associated gap/report updates are separate commits on the audit branch after PR #32. They are proposed in draft PR #33 and have not been merged into main.

## 4. Phase 1 execution-branch CI evidence

On the PR #32 head SHA `b53075dec9efad0b71514ffde92dcba54cc3997e`:
- Python tests run [51962709255](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962709255): completed SUCCESS; Python 3.13 and 3.11 jobs passed compile and regression tests.
- Cross-platform Python tests run [51962709329](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962709329): completed SUCCESS; Ubuntu and Windows jobs passed for Python 3.11 and 3.12; complete available test suite and dataset audit passed; Windows PowerShell parser step passed.
- Static import audit run [51962709261](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51962709261): completed SUCCESS and uploaded the graph artifact.

These are GitHub-hosted CI runs. They do not execute the Phase 1 baseline collector on the operator's Windows checkout.

## 5. Acceptance decision remains unchanged

PR #32 merging does not mean Phase 1 is accepted. The mandatory blockers remain:
- canonical original DK-001–DK-060 register not located;
- authoritative 340+ dimension catalogue not located;
- full edge-by-edge and runtime import/dependency/SBOM review not complete;
- local Windows baseline and ignored model/database inventory not executed;
- raw dataset artifacts/row lineage and some exact licence decisions not verifiable from the tracked tree.

**Phase 1: BLOCKED — NOT ACCEPTED. Phase 2: BLOCKED — NOT STARTED.**

No model training, dataset acquisition, detector runtime modification or deployment occurred during this audit.
