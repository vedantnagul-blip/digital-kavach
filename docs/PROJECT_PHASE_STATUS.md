# Digital Kavach — complete phase tracker

**Scope:** Python repository `vedantnagul-blip/digital-kavach`. This tracker reflects GitHub branch/PR and workflow evidence checked on 2026-12-23. It does not make claims about unpushed files on a developer's Windows computer.

## Phase-by-phase status

| Phase | Scope | Repository status | Evidence / remaining work |
|---|---|---|---|
| 1 | Initial offline detection and regression foundation | Superseded / reconciliation required | PR #1 remains open and unmergeable. Do not merge it blindly; compare its changes with the later merged foundation and current main before deciding whether any unique code is still needed. |
| 2 | Documentation and CI foundation | Merged | PR #2 merged into main. |
| 3 | Advanced detection and model-evaluation improvements | Merged | PR #3 merged into main; later phases add further corrections. |
| 4 | Detection integration and reliability | Merged through reconciled branch | Original PR #4 was closed unmerged; reconciled PR #6 merged into main. |
| 5 | Threat intelligence and dataset quality | Merged through reconciled branch | Original PR #5 was closed unmerged; reconciled PR #7 merged into main. |
| 6 | Dataset audit and multilingual message-model split integrity | Merged | PR #8 merged into main. |
| 7 | Production-hardening foundation | Implemented on branch; PR open | PR #9 is open and mergeable. Its Python tests workflow completed successfully. Environment-specific backup/restore, SMTP delivery, operator sign-off and security review still require execution in the target environment. |
| 8 | Model evaluation hardening and provenance | Implemented on branch; PR open | PR #10 is open and mergeable. Its Python tests workflow completed successfully. The model-training workflow on the Phase 8 auxiliary-data branch completed successfully. Independent evidence gates remain open as listed below. |

## Latest Phase 8 auxiliary-data change

PR #11 adds the ScamShield public Indian SMS corpus to the dataset registry as a disabled-by-default, partially verified auxiliary source. It documents label provenance and prohibits using the source as an independent test set or real-world accuracy evidence.

- The source's row count is publisher-reported and has not been independently re-counted by Digital Kavach.
- No source dataset bytes were imported by this change.
- The successful GitHub Actions run validates the repository's existing collection, cleaning, audit, training, offline intelligence build and regression-test workflow. It does not validate ScamShield data import because that source remains disabled by default.

## Evidence gates that cannot be closed by code alone

### A. Independent Indian-language message benchmark

Still required:
- Legally usable, representative and independently human-labelled scam and benign examples.
- Adequate English, Hindi, Marathi and code-mixed support, with script/language recorded.
- Privacy/PII review, source licence and provenance, campaign/template-aware deduplication.
- A frozen untouched test partition, with per-language precision, recall, FPR, FNR, support and confidence intervals.

Synthetic examples, generic spam labels and partly keyword-derived smishing labels may be used only as clearly marked auxiliary development data.

### B. Independent time-separated URL benchmark

Still required:
- Timestamped phishing observations from immutable source snapshots.
- Independently collected benign full URLs from matching time windows.
- Exact URL and registered-domain deduplication across partitions.
- A predeclared time cut-off and independent label verification.

A static URL dataset without per-record timestamps cannot establish future-campaign performance. A popularity ranking is not verified benign ground truth.

### C. Real-world performance claim

Still prohibited until A and B are complete and evaluated. Do not advertise a real-world accuracy percentage, calibrated scam probability, or production-certified detection performance from synthetic, stale, popularity-derived or partly heuristic labels.

## Phase 7 operational sign-off still required

The repository provides operator tooling and a deployment runbook. These actions require the actual target computer and accountable operator; GitHub CI cannot substitute for them:

1. Run a backup and restore drill against a copy of the target SQLite database.
2. Verify the local dashboard is loopback-only and test health/metrics output.
3. Configure SMTP secrets in the private process environment and confirm alert plus recovery email delivery.
4. Archive and roll back a known-good model release in an isolated test directory.
5. Complete a dependency/security review and resolve any critical/high findings.
6. Record environment-specific privacy, retention, access, incident-response and reviewer sign-off evidence.

## Merge and local-work safety

PR chain:
- PR #9 (Phase 7) targets `main`.
- PR #10 (Phase 8) targets PR #9's branch.
- PR #11 (auxiliary dataset governance) targets PR #10's branch.

Do not merge PR #9/#10/#11 out of order. Do not merge or reset branches until the developer's local unpushed changes have been backed up and reconciled. GitHub-hosted branch work does not prove the local Windows checkout contains the same commits or artifacts.

## Overall conclusion

Phases 2–6 are merged. Phase 7 and Phase 8 implementation work is present on the open PR chain and their previously checked Python test workflows passed. Phase 1's old PR is unresolved/superseded and needs a code-difference review, not a blind merge. The remaining independent data benchmarks and target-machine operational sign-offs are real evidence tasks, not code tasks; they must remain marked open until performed.
