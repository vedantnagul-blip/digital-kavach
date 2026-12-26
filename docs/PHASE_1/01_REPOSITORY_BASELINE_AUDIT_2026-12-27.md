# Digital Kavach — Sub-phase 1.1 Repository Architecture and Baseline Audit

**Audit date:** 2026-12-27  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Audited ref:** `main`  
**Audited commit:** `9a350480efccc13ae6cba7a9891de10d32605bd4`  
**Execution branch:** `phase1/01-repository-baseline-audit-2026-12-27`  
**Sub-phase status:** **IN_PROGRESS — NOT ACCEPTED**  
**Production status:** **NOT APPROVED**

## 1. Executive decision

The current main branch is a Python modular monolith with an offline-first, rules-led detection path and optional local scikit-learn inference. It includes a CLI, Streamlit UI, URL/message/UPI analysis, SQLite persistence, threat-intelligence ingestion, data and model workflows, and a substantial regression suite.

The live repository was revalidated rather than relying on earlier audit reports. PR #41 is merged into main at the audited commit. Its current Phase 2 workflow ran successfully, but the generated acceptance evidence explicitly keeps Phase 2 **NOT ACCEPTED**, marks protected-test confidentiality **BLOCKED**, and leaves Phase 3 training unauthorized.

This is a baseline audit, not a remediation PR. No detector behavior, dataset, model or production configuration was changed.

## 2. Live repository identity and Git state

| Item | Verified result |
|---|---|
| Latest main commit observed | `9a350480efccc13ae6cba7a9891de10d32605bd4` |
| Latest commit message | Merge PR #41 — Phase 2 reconciliation and artifact security |
| PR #41 | Merged to main; merge commit is the audited SHA |
| Branch refs | 38 returned; branch search pagination completed |
| Pull requests | 40 surfaced in repository search |
| Open PR requiring caution | PR #1, head `67173d6c6b172d42b632b943f58e8194a7fb536f` |
| PR #1 comparison | Diverged; PR branch is 2 commits ahead / 483 behind main; GitHub reports mergeable=false |
| Merge policy | Do not merge PR #1 wholesale; selectively reconcile only after fresh source review |

PR #41: https://github.com/vedantnagul-blip/digital-kavach/pull/41  
PR #1: https://github.com/vedantnagul-blip/digital-kavach/pull/1  
Audited commit: https://github.com/vedantnagul-blip/digital-kavach/commit/9a350480efccc13ae6cba7a9891de10d32605bd4

## 3. Repository inventory

The recursive Git tree for the audited commit was complete and not truncated.

| Measure | Current tracked-tree result |
|---|---:|
| Tree entries | 299 |
| Python files | 124 |
| Python test files under `tests/` | 52 |
| GitHub Actions workflow files | 7 |
| Tracked executable `.joblib` models | 0 |
| Tracked model metadata files | 3 (URL, Message, Brand) |
| Synthetic Indian-message CSVs | 3 |
| Independent validation corpus | Not present; templates only |
| Raw / processed / external data directories | Placeholder files only |

Tracked model metadata is not an executable model. A clean clone therefore cannot demonstrate local ML inference without separately provisioning trusted model artifacts. The current tracked tree does not include a Category model artifact or Category model metadata.

## 4. Architecture map

```text
CLI (main.py) -------------------+
                                |
Streamlit UI (app.py) ----------+--> RiskEngine
                                      |
                 +--------------------+--------------------+
                 |                    |                    |
          MessageDetector        URLDetector         UPI parser
                 |                    |
       ScamPatternEngine       DomainDetector
       text indicators         Brand impersonation
       imported rules          URL structural features
       embedded URL scan       local threat-intel lookup
                 |                    |
                 +--------- Signals / evidence -----------+
                                      |
                            Evidence aggregation
                                      |
                         Risk score and verdict policy
                                      |
                         JSON result / UI / SQLite log

Supporting packages:
  config/             settings and logging
  features/           text, URL and domain features
  knowledge_base/     scam rules, brand/domain references
  datasets/           acquisition, cleaning, validation, deduplication
  models/             optional local training, inference and evaluation
  threat_intelligence/ feed ingestion and local intelligence
  database/            SQLAlchemy / SQLite persistence
  scripts/             operations, audits, training and recovery
  tests/               unit, integration, security and regression tests
```

### Entry points and observed commands

The live `main.py` defines:
- `scan --value ... --type auto|url|message|qr`
- `batch --input ... --column ... --type ...`
- `status`
- `collect`, `clean`, `train`, `evaluate`, `update`, `report`

The Streamlit application delegates to the same RiskEngine. URL scanning is documented and implemented as offline: it does not visit submitted URLs, follow redirects or perform DNS lookups. UPI QR payload text is parsed without opening its destination.

The current entry points demonstrate message-text analysis, not a dedicated MIME/email parser. Email-specific headers, MIME attachment inspection and mailbox ingestion are not established by this baseline.

## 5. Current CI and reproducible baseline evidence

All runs below are associated with the audited main merge commit or its exact main push event.

| Workflow | Run | Verified result |
|---|---:|---|
| Phase 2 controlled acquisition and technical/governance evidence | [51988082043](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51988082043) | SUCCESS; focused Phase 2 regression tests, acquisition, hashes, audits, governance and sanitized artifact steps completed |
| Python tests, Python 3.11 / 3.13 | [51988082089](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51988082089) | Both jobs SUCCESS; each reported 405 passed, 10 skipped |
| Cross-platform tests, Python 3.11 / 3.12 on Ubuntu and Windows | [51988082163](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51988082163) | All four jobs SUCCESS; each reported 405 passed, 10 skipped; dataset audit passed; Windows PowerShell scripts parsed and baseline collector executed on hosted Windows |
| Runtime import / SBOM / dependency audit | [51988082163](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51988082163) | Job SUCCESS under the documented temporary Pillow vulnerability exception |

The Phase 2 evidence artifact from the main-branch run was ID `17927865718`, 120,574 bytes, SHA-256 `a41844edfb8293ec7ddb0ace8ee630a56a78fc56857bd6434ce23a67d65510da`; it expires on 2027-01-02. The PR #42 technical-evidence run [51991425708](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51991425708) also succeeded and produced sanitized artifact ID `17929500427` (120,731 bytes; SHA-256 `32a4119425501f47793c239e8b8f398142bfc3fa773d9380e86b703f96557d1e`). Both artifacts exclude raw snapshots and protected-test material.

### PR #42 checks on audited head `3ac54acbcfd4e69a85465d1d5e91d1c6f00e0814`

- [Python tests run 51991425719](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51991425719): Python 3.11 and 3.13 jobs both SUCCESS; each reported 405 passed, 10 skipped.
- [Cross-platform tests and supply-chain run 51991425720](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51991425720): Ubuntu and Windows × Python 3.11/3.12 jobs SUCCESS; each test job reported 405 passed, 10 skipped. The Windows baseline collector ran on both hosted Windows jobs and uploaded artifacts `17929430420` and `17928853616`. The dependency/SBOM job succeeded under the same explicit Pillow exception.
- [Static import graph run 51991425714](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51991425714): SUCCESS. The artifact `17928858203` (SHA-256 `eb3dfcbb9af113c9ac9ddcdd5d8c182232f5d877f898163aecf812da952ded04`) reports 124 modules, 267 internal import edges, 31 entry-point candidates, 3 dynamic-import sites, 0 unresolved imports, 0 parse errors and 0 circular-import components. The three dynamic-import sites remain manual-review items.
- [Phase 2 technical-evidence run 51991425708](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51991425708): SUCCESS as a technical-evidence workflow only. The generated final acceptance artifact still reports Phase 2 NOT ACCEPTED, final technical status BLOCKED by protected-test confidentiality, and Phase 3 training NOT AUTHORIZED / NOT PERFORMED.

PR #42 remains a draft and has not been merged. These checks are on the documented audit head; a later metadata-only commit is separately rechecked before any acceptance decision.

**Interpretation:** CI is green for the exact runs above. Ten tests are skipped because clean CI does not provision ignored model/data/database artifacts. A hosted Windows run is not a substitute for a baseline collected from the project owner's own Windows installation. No local owner-machine execution was performed in this audit.

## 6. Phase 2 gate revalidation — hard blocker

The exact Phase 2 artifact generated from main commit `9a350480efccc13ae6cba7a9891de10d32605bd4` records:

- `PHASE2_ACCEPTANCE_STATUS = PHASE2_NOT_ACCEPTED`
- `TECHNICAL_AUDIT_STATUS = BLOCKED`
- `protected_test_confidentiality_status = BLOCKED`
- `phase3_training_authorized = false`
- `training_performed = false`
- No technical errors and no technical blockers were emitted by that acceptance run; the protected-test confidentiality requirement still prevents technical acceptance.

The governance validator itself reports `governance_validation = PASS`. This means the register was validated and its five outstanding gates were correctly preserved; it does **not** mean the external gates passed.

| Mandatory gate | Current status |
|---|---|
| Independent human review and adjudication | PENDING_EXTERNAL_REVIEW |
| Legal and dataset-terms approval | PENDING_LEGAL_APPROVAL |
| SMS campaign / near-duplicate adjudication | PENDING_EXTERNAL_REVIEW |
| PhiUSIIL URL-only feature approval | PENDING_EXTERNAL_REVIEW |
| Protected-test custodian and access authorization | PENDING_OWNER_AUTHORIZATION |

The public-source deterministic split is reconstructable and is not a confidential protected test set. Historical artifact access logs/effective ACLs were not available for independent verification. The 56-column PhiUSIIL inventory is generated, but the production URL-only feature allowlist remains empty and disabled.

**Phase 3 training and tuning are prohibited until Phase 2 technical AND governance acceptance is independently evidenced on the approved main commit.**

## 7. Prioritized source-backed findings

| ID | Priority | Finding revalidated at current main | Required disposition |
|---|---|---|---|
| BASE-001 | P0 | `models/prediction.py::predict_proba` and `predict_proba_features` return numeric zero scores when the model is missing or inference raises. Callers cannot distinguish a valid low score from unavailable/failed inference. | Replace float-only failure semantics with typed inference outcomes; callers must treat unavailable/failed/invalid as no model evidence, never as a benign prediction. |
| BASE-002 | P0 | `.github/workflows/train-models.yml` is manually dispatchable and directly runs collection, cleaning, dataset audit and model training. It does not enforce the new Phase 2 acceptance register or `phase3_training_authorized` gate before training. | Add a fail-closed governance preflight and ensure training cannot start until authorized Phase 2 evidence is verified. Do not run this workflow now. |
| BASE-003 | P1 | `detection/risk_engine.py` validates public scan input before the typed error-result boundary in `scan`, `scan_url`, `scan_message` and `scan_qr_payload`; invalid type/oversized input may raise rather than return a typed invalid/unverified result. | Define consistent public-boundary input outcomes and add regression tests. Never map invalid input to SAFE. |
| BASE-004 | P1 | No tracked `.joblib` artifacts exist; only three model metadata JSON files are tracked. | Keep rules-only operation explicit; establish trusted artifact provisioning, hash/schema checks and model readiness before claiming ML availability. |
| BASE-005 | P1 | The message model metadata describes a 14-row synthetic holdout with F1 0.80 and false-positive rate 0.20; it warns that most Indian-language examples are synthetic. | Do not claim real-world accuracy. Obtain an independently sourced, legally usable and human-reviewed multilingual corpus before production claims. |
| BASE-006 | P1 | Phase 2 protected-test confidentiality is BLOCKED; the public deterministic split is reconstructable and no custodian is appointed. | Design genuinely isolated evaluation data and obtain owner-appointed custodian/access controls. |
| BASE-007 | P1 | Unfiltered `pip-audit` found Pillow 13.0.0 / CVE-2026-137940. CI succeeds only because a narrow temporary exception is active through 2027-01-09; this is not a vulnerability fix or a zero-finding audit. | Remove the vulnerable transitive dependency when a compatible patched release is verified; remove the exception and require a clean unfiltered audit. |
| BASE-008 | P1 | The Phase 2 README and governance register on main still contain stale pre-merge references/status text. The current generated artifact is bound to main SHA `9a350...` and explicitly reports Phase 2 NOT ACCEPTED / technical BLOCKED. | Reconcile Phase 2 status documentation in its assigned revalidation sub-phase; do not infer acceptance from the green workflow. |
| BASE-009 | P1 | `scripts/healthcheck.py::check_models` checks artifact filenames and metadata presence/JSON shape but deliberately does not verify model hash, schema compatibility or smoke inference. | Separate service liveness from ML readiness and report artifact verification state accurately without deserializing untrusted files. |
| BASE-010 | P1 | The independent validation files are templates; raw/processed/external datasets and model binaries are not part of the tracked clean checkout. | Document reproducible trusted provisioning and ensure tests do not silently skip required release acceptance checks. |
| BASE-011 | P2 | `requirements.txt` uses broad lower bounds and no tracked lockfile was found in the current tree. | Define supported dependency constraints and a reproducible, hash-verified installation lock strategy. |
| BASE-012 | P2 | The current app accepts message text and URLs, but no dedicated MIME/email parser or attachment analysis path was found in the inspected entry points. | Decide and document whether email support means pasted body text only or implement a bounded, safe email parser in the assigned application phase. |
| BASE-013 | P2 | A static dependency/import audit generator exists, but no fresh import-graph artifact for this exact main SHA was present in the inspected main tree. | Generate and inspect the graph in the Phase 1 static-audit PR workflow; review dynamic imports and cycles. |
| BASE-014 | P2 | The Phase 2 docs still refer to the pre-PR #41 main SHA and say closure integration is pending even though PR #41 is merged. | Update point-in-time documentation and preserve historical records rather than silently rewriting old audit evidence. |

## 8. Unverified items — explicitly not assumed

The following cannot be certified from the current repository-hosted evidence:
- Files, databases or model binaries ignored on the owner's Windows machine.
- A clean install and end-to-end scan on the owner's actual Windows host.
- Real-world detection precision/recall on current Indian fraud traffic.
- Independent multilingual label quality or representativeness.
- Effective historical GitHub artifact ACLs and download history.
- Legal approval for the project's intended training, retention, commercial-use or redistribution scope.
- Independent SMS campaign adjudication and PhiUSIIL feature parity approval.
- Production API, native email/MIME ingestion or safe attachment analysis.
- Production deployment, rollback drill, monitoring ownership or signed release.

## 9. Sub-phase 1.1 acceptance checklist

| Criterion | Result |
|---|---|
| Current main SHA and PR/branch state revalidated | PASS |
| Repository package/entry-point inventory | PASS |
| Architecture map | PASS — high-level source-backed map; import-edge graph still pending |
| CI baseline and exact test evidence captured | PASS |
| Material prior Phase 2 claims revalidated against current artifact | PASS |
| Prioritized source-backed findings recorded | PASS |
| Import graph generated and inspected on this exact SHA | PENDING |
| Owner-local Windows baseline | PENDING — hosted Windows collector ran; owner-machine baseline is deferred to P1.02 |
| Final sub-phase acceptance | **IN_PROGRESS — NOT ACCEPTED; PR #42 review pending** |

## 10. Next work boundary

This PR is limited to Sub-phase 1.1 baseline evidence and the master register. It does not fix the findings above, start Phase 1.2, modify Phase 2, train models, or change the detection engine. After this PR's CI and review, stop and issue the Sub-phase 1.1 decision. Do not proceed to another sub-phase automatically.


## 11. PR and execution traceability

- Draft PR: https://github.com/vedantnagul-blip/digital-kavach/pull/42
- Execution branch: `phase1/01-repository-baseline-audit-2026-12-27`
- Initial baseline SHA: `9a350480efccc13ae6cba7a9891de10d32605bd4`
- Audit/register implementation commit: `65f97df7427c4e88a609f297acfb96234be64dd1`
- PR CI is being run against the draft PR. Final acceptance remains IN_PROGRESS until the static import graph, PR checks and review evidence are inspected.


## 12. Final evidence interpretation

The static import-graph requirement for P1.01 is now evidenced by the PR workflow artifact. The graph reports no statically unresolved project imports, parse errors or circular-import components. This is not proof of runtime reachability or the absence of dynamic import behavior: three dynamic-import sites are recorded and must be manually reviewed in the later architecture/dependency sub-phases.

The hosted Windows baseline script executed successfully on Python 3.11 and 3.12 CI runners. It does not inspect the owner's actual machine; that local environment and ignored artifacts remain unverified and are tracked for P1.02.

All PR #42 workflows on the audited head completed successfully. The Phase 2 workflow's success is strictly a technical-evidence result; its final acceptance decision remains blocked. The Pillow finding remains an explicit temporary exception, not a clean security audit. P1.01 remains IN_PROGRESS until PR review/acceptance.
