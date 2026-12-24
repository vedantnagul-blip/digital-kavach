# Digital Kavach — release-readiness register

**Last repository audit:** 2026-12-24  
**Audited main commit:** `a227ceec2824b216def045e0f15fde3b511452cc`  
**Decision:** **NOT APPROVED FOR PRODUCTION DEPLOYMENT**

This register distinguishes repository implementation from evidence that must come from independent data review or the actual deployment host. Do not remove a blocker merely because a unit test or CI job passes.

## Evidence currently verified

| Area | Evidence | Decision |
|---|---|---|
| Main-branch automated CI | GitHub Actions run [51622419638](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51622419638): Python 3.11/3.12 on Ubuntu/Windows all succeeded. | Pass for this commit and this CI matrix only |
| Phase 7 hardening foundation | Phase 7 changes are included in main commit `a227ceec2824b216def045e0f15fde3b511452cc`. | Implemented; host drills remain |
| Independent multilingual validation | `data/validation/message_validation_template.csv` contains only its header. | Blocked |
| Message model evidence | `models/saved/message_model.metadata.json` describes a 14-row synthetic holdout (F1 0.80, FPR 0.20) and warns that most Indian-language examples are synthetic. | Not adequate for real-world claims |
| PR #1 integration | PR #1 head `67173d6c6b172d42b632b943f58e8194a7fb536f` is 151 commits behind main and 2 commits ahead; GitHub reports mergeability `dirty`. | Do not merge blindly; selectively reconcile |
| Windows operational acceptance | The repository includes `scripts/phase7_windows_acceptance.ps1` and a runbook. No operator evidence from the actual host is recorded here. | Blocked pending execution |
| Public production release | No published GitHub release was present at audit time. | Not released |

## Mandatory release gates

### A. Integration and regression safety

- [ ] Reconcile the useful PR #1 changes against current main without reverting Phase 7/8/9 work.
- [ ] Add tests for every accepted detector change, including malformed input, Markdown/bracketed URLs, link limits, brand impersonation and false-positive guards.
- [ ] Run the full test suite and dataset audit on the final release commit.
- [ ] Verify the Windows/Ubuntu × Python 3.11/3.12 CI matrix is green on that exact commit.
- [ ] Do not merge a stale branch solely to clear an open-PR count.

### B. Independent multilingual dataset and model evaluation

- [ ] Supply a legally usable, independently sourced corpus with English (`en`), Hindi (`hi`), Marathi (`mr`) and Hinglish labels.
- [ ] Record exact source ID, immutable revision, licence, human reviewer and review status for every row.
- [ ] Complete licence, PII, source-family, exact/near-duplicate and representativeness review.
- [ ] Keep calibration and untouched test partitions separate; no tuning against the test partition.
- [ ] Ensure safe and scam examples are both represented in each language and partition.
- [ ] Run `scripts/audit_message_validation.py`, obtain human sign-off, then run calibration/evaluation.
- [ ] Publish per-language confusion matrices, precision, recall, FPR, FNR, PR-AUC, Brier score, ECE, sample sizes and confidence intervals.
- [ ] Set launch thresholds based on the intended use and measured false-positive/false-negative costs.
- [ ] Do not describe synthetic-only or small holdout scores as real-world accuracy.

No qualifying human-reviewed corpus is currently present. Do not manufacture one to make the gate pass.

### C. Windows deployment acceptance

Run the acceptance script on the intended Windows host after installing dependencies and preparing the real database/model paths:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pytest -q tests
.\scripts\phase7_windows_acceptance.ps1 -Python python -DatabasePath data/processed/digital_kavach.db -ModelsPath models/saved
```

- [ ] Inspect every `PASS`, `FAIL`, `BLOCKED`, `REVIEW` and `NOT_RUN` entry in the generated JSON report.
- [ ] Complete a real backup and restore to an isolated path; verify SQLite integrity and application-level row counts.
- [ ] Verify dashboard is reachable only on loopback and cannot be accessed from another host.
- [ ] Configure SMTP via environment variables and verify both failure and recovery email receipt in a monitored inbox.
- [ ] Rehearse model archive and rollback using known-good, hash-verified artifacts.
- [ ] Review Windows ACLs, service account, secrets, backup permissions, retention and incident-response ownership.
- [ ] Keep the acceptance report redacted; never commit credentials, private messages or personal data.

A GitHub-hosted Windows runner is not the user's actual deployment host. A script parse check is not an operational drill.

### D. Security and supply chain

- [ ] Review dependency vulnerabilities and pin/lock the production dependency set.
- [ ] Review secret scanning, repository permissions and workflow token permissions.
- [ ] Verify model artifact hashes and trusted provenance before loading joblib files.
- [ ] Review input limits, exception handling, path traversal, archive extraction and database file permissions.
- [ ] Review data retention, deletion and backup encryption against the deployment's lawful basis and policy.
- [ ] Reassess controls if the system is exposed beyond a single-user loopback Windows environment.

### E. Release package and installation

- [ ] Generate a source archive from the exact release commit.
- [ ] Include a SHA-256 checksum and release manifest.
- [ ] Verify clean extraction, installation and smoke tests on a fresh Windows environment.
- [ ] Verify that secrets, local databases, private datasets, caches and untrusted model files are not included.
- [ ] Document model-artifact provisioning; model binaries are not committed in this repository.
- [ ] Publish a versioned GitHub release only after gates A–E are approved.

## Safe operating boundary

Until these gates are closed, use Digital Kavach for development, controlled testing and analyst assistance only. Do not use it as an autonomous decision-maker, a guarantee of safety, or the only protection for banking/payment activity. Unknown, untested or unsupported inputs must not be represented as confirmed safe.

## Final sign-off

A release owner and independent reviewer must record the exact commit SHA, dataset SHA-256, model hashes, test/CI run URLs, Windows acceptance evidence, security review and approval date. If any mandatory gate is missing, the release status remains **NOT APPROVED FOR PRODUCTION**.
