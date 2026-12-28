# Digital Kavach — Master Project Execution Register

**Prompt source:** `Digital_Kavach_100_Subphase_Prompt_Pack.md`  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Baseline main SHA:** `9a350480efccc13ae6cba7a9891de10d32605bd4`  
**Register created:** 2026-12-27  
**Overall status:** **INCOMPLETE — NOT APPROVED FOR PRODUCTION**

This register tracks the 100 exact sub-phases in the supplied prompt pack. Existing code or an older PR is not automatically accepted against these criteria. `ACCEPTED` requires evidence, passing checks on the final commit, dependency approval and the required review. P1.01 was merged in PR #42. P1.02 was accepted after PR #49 merged. P1.03's implementation and evidence PRs #52 and #54 are merged, independent review is approved, and post-merge CI passed; formal P1.03 acceptance remains pending the authorized legal/license disposition.

## Phase-level status

| Phase | Scope | Current status |
|---|---|---|
| 1 | Engineering foundation | IN_PROGRESS — P1.02 ACCEPTED; P1.03 NOT ACCEPTED (legal/license disposition pending) |
| 2 | Dataset governance and technical validation | BLOCKED — Phase 1 acceptance prerequisite; five external gates pending |
| 3 | Machine-learning foundation | BLOCKED — Phase 2 technical and governance acceptance required; no training authorized |
| 4 | Advanced fraud intelligence | BLOCKED — prior phase acceptance required |
| 5 | Unified detection engine | BLOCKED — prior phase acceptance required |
| 6 | Production Python application | BLOCKED — prior phase acceptance required |
| 7 | Security and adversarial testing | BLOCKED — prior phase acceptance required |
| 8 | Performance and reliability | BLOCKED — prior phase acceptance required |
| 9 | Independent validation | BLOCKED — prior phase acceptance required |
| 10 | Production release | BLOCKED — prior phase acceptance required |

## Register fields

- **Initial SHA / final SHA:** the audited base and implementation commit for that sub-phase.
- **Files / tests / security / evidence:** actual changed files, commands/results and evidence references; use `NOT RUN` or `NOT ASSESSED` when absent.
- **PR:** the reviewable PR for the sub-phase.
- **Acceptance:** PASS is not ACCEPTED; only an authorized, evidence-backed decision can set ACCEPTED.
- **Blocker:** the exact predecessor or external dependency preventing progress.

## 100-sub-phase register

| ID | Sub-phase | Dependencies | Status | Branch | Initial SHA | Final SHA | Files modified | Tests executed / results | Security findings | Evidence | PR | Acceptance | Outstanding blockers |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| P1.01 | Repository architecture and baseline audit | None | **ACCEPTED** | phase1/01-repository-baseline-audit-2026-12-27 | `9a350480efccc13ae6cba7a9891de10d32605bd4` | `10d5533bb32c686ead99ceb58f553525bde5688c` (PR #42 merge commit) | docs/PHASE_1/01_REPOSITORY_BASELINE_AUDIT_2026-12-27.md; docs/PROJECT_EXECUTION_REGISTER.md | PR #42 final-head runs: 51991852421 Python tests SUCCESS; 51991852376 cross-platform/supply-chain SUCCESS; 51991852387 Phase 2 evidence SUCCESS; 51991852465 static audit SUCCESS. Main merge runs: 52144306127 Python 3.11/3.13 SUCCESS; 52144306129 Windows/Ubuntu × Python 3.11/3.12 plus supply-chain SUCCESS; 52144306149 Phase 2 evidence SUCCESS (not acceptance). | P0 BASE-001 inference failure-to-zero; P0 BASE-002 training workflow lacks Phase 2 gate; P1 Pillow CVE temporary exception; see audit | Audit report; static graph artifact 17928858203; Phase 2 evidence artifacts 17929500427 and 17927865718; hosted Windows baseline artifacts 17929430420 / 17928853616 | [PR #42](https://github.com/vedantnagul-blip/digital-kavach/pull/42) — merged | ACCEPTED BY MERGE | Owner-local Windows baseline deferred to P1.02; Phase 2 gates remain blocked; Phase 3 training prohibited. |
| P1.02 | Python compatibility and environment reproducibility | P1.01 ACCEPTED | **ACCEPTED** | phase1/02-python-compatibility-environment-2026-12-27; phase1/02-status-db-bootstrap-fix-2026-12-28; phase1/02-evidence-addendum-2026-12-28; phase1/02-owner-regression-revalidation-2026-12-28; phase1/02-final-acceptance-2026-12-28 | `10d5533bb32c686ead99ceb58f553525bde5688c` | `e2adc0f2ca9c4d18aa2624f01d6e2108ae483941` (P1.02 acceptance record merged) | docs/PHASE_1/02_PYTHON_COMPATIBILITY_ENVIRONMENT_AUDIT_2026-12-27.md; README.md; docs/PROJECT_EXECUTION_REGISTER.md; main.py; tests/test_status_command.py | Owner Windows baseline: Python 3.12.10, pip 26.3.1, pytest 9.2.0; 405 passed, 10 skipped. Owner post-merge focused regression: 1 passed; python main.py status exit 0; python -m pip check clean. | ENV-002 dependency pinning moved to P1.03; ENV-004 configuration validation remains later hardening; fresh SQLite status defect fixed in PR #44. | Owner baseline SHA-256 B87C30AD0410B00765A7C658AD83D95947067881135D06B9FA3AC4AF7B89170A; PR #44 CI; owner post-merge regression; independent APPROVED review of PR #44 by saicharannagul-cpu; PR #49 acceptance record | PR #43, #44, #45, #46, #47, #48 and #49 merged | ACCEPTED — PR #49 merged | P1.02 acceptance documented in main; P1.03 is the next active sub-phase. |
| P1.03 | Dependency inventory and supply-chain baseline | P1.02 ACCEPTED (PR #49 merged) | **FINAL_ACCEPTANCE_REVIEW** | phase1/03-dependency-supply-chain-2026-12-28; phase1/03-lock-evidence-2026-12-28; phase1/03-final-acceptance-2026-12-28 | `e2adc0f2ca9c4d18aa2624f01d6e2108ae483941` | `78c5807d74b2dfa7564a2f136f442ba7d12bd5b4` (PR #54 merge commit) | requirements.txt; requirements-dev.txt; requirements.lock; requirements-dev.lock; README.md; docs/PHASE_1/03_DEPENDENCY_INVENTORY_SUPPLY_CHAIN_BASELINE_2026-12-28.md; .github/workflows/tests.yml; .github/workflows/python-tests.yml; .github/workflows/p1-03-lock-evidence.yml; scripts/phase1_dependency_audit.py; scripts/check_pip_audit_policy.py; config/security/pip_audit_exceptions.json; tests/test_phase1_pip_audit_policy.py | PR #52 dedicated lock workflow passed hash-enforced runtime/dev installs, pip check, tests and lock reproducibility. Post-merge PR #54 main-commit runs: 52338853533 Python tests SUCCESS; 52338853389 Python tests SUCCESS; 52338853320 Phase 2 controlled acquisition workflow SUCCESS (workflow evidence only, not Phase 2 acceptance); 52338853280 source ZIP SUCCESS. | Pillow 13.0.0 / CVE-2026-137940 remains the sole pip-audit finding; exact-version temporary exception expires 2027-01-09; risk owner repository maintainer. License inventory generated; authorized legal/license disposition remains pending. | PR #52 merge SHA `6b2df81b9d4e59f4188365d92afe3977849b28f2`; PR #54 merge SHA `78c5807d74b2dfa7564a2f136f442ba7d12bd5b4`; PR #54 independent APPROVED review by `saicharannagul-cpu`; post-merge Actions runs 52338853533, 52338853389, 52338853320, 52338853280; Windows baseline artifacts 18066608803 and 18067951567; runtime supply-chain artifact 18066163105; GitHub advisory GHSA-rr9w-vmjp-9cg9; policy boundary tests PR #53 | PR #50, #51, #52, #54 merged | **NOT ACCEPTED — authorized legal/license disposition pending** | Obtain and record an authorized written legal/license decision; maintain/reassess Pillow exception through 2027-01-09 or upgrade immediately when a patched stable release is confirmed. |
| P1.04 | Code quality, typing and static analysis | P1.03 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P1.05 | Test architecture and regression coverage | P1.04 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P1.06 | CI workflow hardening | P1.05 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P1.07 | Application input and error-handling baseline | P1.06 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P1.08 | Secret, privacy and repository hygiene audit | P1.07 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P1.09 | Documentation and developer workflow consistency | P1.08 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P1.10 | Phase 1 engineering acceptance | P1.09 ACCEPTED | **NOT_STARTED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P1.01 and preceding Phase 1 sub-phase acceptance required. |
| P2.01 | Repository and evidence revalidation | P1.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.02 | Dataset provenance and acquisition audit | P2.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.03 | Dataset quality and label validation | P2.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.04 | Leakage and partition integrity | P2.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.05 | SMS campaign review | P2.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.06 | PhiUSIIL feature audit | P2.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.07 | Protected-test security and access control | P2.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.08 | Legal and licensing approval | P2.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.09 | Independent review and adjudication | P2.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P2.10 | Final technical and governance acceptance | P2.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 1.10 ACCEPTED is a prerequisite; five external governance gates and protected-test confidentiality are also outstanding. |
| P3.01 | ML architecture and requirements | P2.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.02 | Reproducible dataset preparation | P3.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.03 | Baseline model development | P3.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.04 | Algorithm comparison | P3.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.05 | Feature engineering | P3.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.06 | Model training | P3.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.07 | Hyperparameter optimization | P3.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.08 | Model evaluation | P3.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.09 | Threshold optimization | P3.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P3.10 | Model reproducibility | P3.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | P2.10 Phase 2 technical AND governance acceptance required; training/tuning is prohibited meanwhile. |
| P4.01 | URL normalization | P3.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.02 | Domain intelligence | P4.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.03 | Phishing URL detection | P4.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.04 | Short-link analysis | P4.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.05 | Brand impersonation | P4.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.06 | Message intelligence | P4.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.07 | Indian fraud patterns | P4.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.08 | Multilingual detection | P4.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.09 | Threat intelligence | P4.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P4.10 | Unknown-scam detection | P4.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 3.10 ACCEPTED and all inherited phase gates required. |
| P5.01 | Detection architecture | P4.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.02 | Rules engine | P5.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.03 | ML inference engine | P5.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.04 | Multi-signal fusion | P5.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.05 | Risk scoring | P5.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.06 | Confidence management | P5.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.07 | Explanation engine | P5.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.08 | False-positive controls | P5.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.09 | Decision policy | P5.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P5.10 | Integration testing | P5.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 4.10 ACCEPTED and all inherited phase gates required. |
| P6.01 | Application architecture | P5.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.02 | CLI engineering | P6.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.03 | API development | P6.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.04 | Database engineering | P6.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.05 | Offline operation | P6.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.06 | Configuration management | P6.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.07 | Logging and audit trails | P6.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.08 | Error handling | P6.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.09 | Packaging | P6.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P6.10 | User documentation | P6.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 5.10 ACCEPTED and all inherited phase gates required. |
| P7.01 | Threat modeling | P6.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.02 | Input security | P7.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.03 | URL security | P7.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.04 | File security | P7.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.05 | Model security | P7.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.06 | Adversarial testing | P7.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.07 | Dependency security | P7.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.08 | Privacy testing | P7.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.09 | Access security | P7.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P7.10 | Security acceptance | P7.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 6.10 ACCEPTED and all inherited phase gates required. |
| P8.01 | Latency benchmarking | P7.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.02 | Throughput benchmarking | P8.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.03 | Memory profiling | P8.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.04 | Large-batch testing | P8.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.05 | Concurrency testing | P8.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.06 | Failure recovery | P8.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.07 | Offline resilience | P8.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.08 | Storage performance | P8.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.09 | Stress testing | P8.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P8.10 | Reliability acceptance | P8.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 7.10 ACCEPTED and all inherited phase gates required. |
| P9.01 | Blind benchmark | P8.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.02 | Real-world scenario testing | P9.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.03 | False-positive assessment | P9.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.04 | False-negative assessment | P9.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.05 | Multilingual validation | P9.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.06 | Generalization testing | P9.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.07 | Reproducibility audit | P9.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.08 | Model comparison | P9.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.09 | External review | P9.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P9.10 | Release qualification | P9.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 8.10 ACCEPTED and all inherited phase gates required. |
| P10.01 | Release architecture | P9.10 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.02 | Versioning | P10.01 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.03 | Model packaging | P10.02 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.04 | Installation validation | P10.03 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.05 | Documentation | P10.04 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.06 | Monitoring | P10.05 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.07 | Update mechanism | P10.06 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.08 | Rollback | P10.07 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.09 | Release security | P10.08 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |
| P10.10 | Final sign-off | P10.09 ACCEPTED | **BLOCKED** | — | `—` | `—` | — | NOT RUN | NOT ASSESSED | NOT COLLECTED | — | NOT ASSESSED | Phase 9.10 ACCEPTED and all inherited phase gates required. |

## Current hard gates

1. Phase 2 remains `PHASE2_NOT_ACCEPTED`; the latest main evidence reports protected-test confidentiality `BLOCKED`.
2. Five external approvals remain pending: independent human review/adjudication, legal/terms approval, SMS campaign review, PhiUSIIL feature approval, and protected-test custodian/access authorization.
3. The local training workflow currently lacks an automated Phase 2 authorization preflight. It must be corrected before any training is permitted.
4. P1.03's current dependency audit has one Pillow 13.0.0 advisory under a re-reviewed exact-version exception expiring 2027-01-09; upstream GitHub advisory lists no patched version. It is not a clean audit.
5. The open PR #1 is divergent and must not be merged wholesale.

## Change control

Update this register after each sub-phase. Never overwrite historical evidence; append new revalidation records and bind every decision to an exact commit SHA. For P1.01, the recorded final SHA is the audit-evidence commit; later metadata-only commits are tracked by the PR head SHA and the final delivery report. Do not merge without required checks, review and authorization.

### P1.02 owner-side regression revalidation — 2026-12-28

After PR #45, the owner updated local `main` from `origin/main` and ran `python -m pytest -q tests/test_status_command.py` (**1 passed**) followed by `python main.py status` (**exit 0**). The command reported all 12 SQLite tables with zero rows on the clean database. This closes the owner-local fresh-database regression confirmation previously listed as pending. PR #44 and PR #45 are both merged. P1.02 remains **IN_PROGRESS / NOT ACCEPTED** solely because PR #44 still has no submitted independent review in its GitHub review timeline. This revalidation does not authorize P1.03, Phase 2 data acquisition, or Phase 3 training.


### P1.03 post-merge evidence and final acceptance review — 2026-12-28

PR #52 merged at `6b2df81b9d4e59f4188365d92afe3977849b28f2`; PR #54 merged at `78c5807d74b2dfa7564a2f136f442ba7d12bd5b4` after independent APPROVED review by `saicharannagul-cpu`. Post-merge Actions runs on the PR #54 merge commit all completed successfully: 52338853533 (Python tests), 52338853389 (Python tests), 52338853320 (Phase 2 controlled acquisition workflow; workflow success is not Phase 2 acceptance), and 52338853280 (source ZIP). Windows baseline artifacts: 18066608803 (Python 3.11) and 18067951567 (Python 3.12). Runtime supply-chain artifact: 18066163105.

The committed runtime lock resolves Pillow 13.0.0. The GitHub-reviewed advisory GHSA-rr9w-vmjp-9cg9 was rechecked on 2026-12-28; affected versions are <=13.0.0 and patched versions are listed as None. The exact-version exception remains through 2027-01-09, with repository maintainer as risk owner. The application path does not invoke PIL.ImageMath or accept image/TIFF uploads, but the package remains vulnerable and pip-audit is not clean. This is a temporary risk acceptance, not remediation. Legal review of license obligations is not evidenced; the generated license inventory must not be described as legal approval.

P1.03 remains FINAL_ACCEPTANCE_REVIEW / NOT ACCEPTED. PR #54 is merged, independent approval is recorded, and all four post-merge workflows listed above passed. The remaining P1.03 acceptance gate is an authorized written legal/license disposition (including explicit consideration of the temporary Pillow exception). P1.04 remains NOT_STARTED. This documentation update does not authorize P1.04, Phase 2 acceptance, or Phase 3 training.

### New-branch P1.03 revalidation — 2026-12-28

Branch `arena/d8a8e13d-digital-kavach` was inspected at exact baseline `24ce898fa0690c4b28e91684ebf983e39064ab74` (PR #56 merge). PR #56 is merged with no reviews on that PR; the merge is not acceptance evidence for this new work. Fresh GitHub Advisory and PyPI checks still identify Pillow `13.0.0` as affected with no listed patched version. The exception register was not changed; `CVE-2026-137940` remains visible and the recorded expiry remains `2027-01-09`.

The separate unhashed environment passed 427 tests (10 skipped), Ruff, mypy, Bandit (exit 0 with parser warnings), hygiene, compileall, import smoke, and `pip check`. Hash-locked installation on Python `3.11.2` failed because `soupsieve==4.1.6` requires Python `>=3.11.5`; no clean locked install is claimed. Separate no-dependency/no-pip locked audits found one Pillow finding in each lock, with the existing temporary-risk-acceptance policy result. Environment-specific unhashed audits also found unallowlisted soupsieve/tooling findings and are not represented as locked-project results.

No authorized written P1.03 legal/license disposition was found. The request/checklist and full evidence are recorded in `docs/PHASE_1/P1.03_REVALIDATION_AND_AUTHORIZATION_REQUEST_2026-12-28.md`. Formal statuses remain unchanged: P1.03 is **NOT ACCEPTED**, P1.04–P1.10 have not been formally accepted through this revalidation, Phase 2 remains `PHASE2_NOT_ACCEPTED`, and Phase 3 training remains prohibited.

PR #57 subsequently passed all 12 checks on commit `9e923092be361fbab88c9ed4a8a68ab183fa9d0e`, including the hash-lock/clean-install workflow (run `52351062003`) and the runtime/Ubuntu/Windows matrix workflow (run `52351062012`). The PR remains open with no reviews. This CI evidence does not resolve the legal/license or independent-review gates and does not authorize merging or acceptance.
