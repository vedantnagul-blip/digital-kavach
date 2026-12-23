# Phase 7 release-gate register

**Snapshot:** 2026-12-23  
**Branch:** `phase-7/production-hardening`  
**Latest reviewed commit before this register:** `9094e044e65030d3fa8404dac02a1ab4eb1cec18`

This register separates repository work that can be implemented and tested in CI from evidence that requires a real deployment or a lawful, independent dataset. A green CI run is not proof of detection quality or production security.

## Gate status

| Gate | Status | Evidence / remaining action |
|---|---|---|
| 7.1 Architecture and threat-boundary record | Implemented | Validation record and production-hardening plan describe inputs, model trust, offline URL scanning, persisted data and release blockers. |
| 7.2 Message false-positive reduction | Blocked by data | Do not tune on synthetic-only examples and call the result real-world improvement. Obtain a licensed, independently labelled, representative safe/scam validation set; preserve an untouched test set. |
| 7.3 Independent English/Hindi/Marathi/Hinglish validation | Blocked by data | Public candidate screening is documented, but no candidate has passed row-level provenance, overlap, label and language review. Private communications are not required and must not be collected without a lawful basis and consent. |
| 7.4 Calibration and thresholds | Blocked by data | Current scores are not calibrated probabilities. After a representative validation set is approved, fit calibration only on validation data and report Brier score/reliability bins plus threshold-specific precision, recall, FPR and FNR. |
| 7.5 URL and input security | Implemented in repository | Bounded inputs, model path validation and adversarial URL regression tests are present. URL scanner remains offline and does not visit, resolve or redirect submitted URLs. |
| 7.6 Privacy, backup, restore and retention | Code implemented; operational drill pending | Privacy-safe prediction logs, verified SQLite backup/restore utilities and opt-in retention utility have automated tests. A deployment operator must still execute and record a restore drill against the actual backup destination and permissions. |
| 7.7 Model supply-chain and operational monitoring | Partial | Training metadata records dataset/model hashes, seed and runtime versions; healthcheck verifies DB integrity/schema and model metadata without deserializing joblib. Deployment monitoring, alert delivery, SLOs, access policy, dependency vulnerability triage and actual model rollback rehearsal remain deployment tasks. |
| 7.8 Final verification | CI passed for reviewed SHA; release blocked | The latest reviewed SHA `9094e044e65030d3fa8404dac02a1ab4eb1cec18` passed the four-job Windows/Ubuntu × Python 3.11/3.12 matrix (push run #314 and PR run #315). This validates repository tests only. |

## Why the data gates remain blocked

The existing message data includes English SMS spam and synthetic Indian-language examples. The reviewed public candidates have publisher-declared licence/size claims but still require immutable revision capture, exact licence review, row-level source and label checks, PII screening, exact/near-duplicate family analysis and reviewer sign-off. None is approved as independent evaluation data.

Do not fabricate messages, use synthetic rows as independent real-world validation, or treat a dataset's licence badge as a complete legal assessment. Do not infer that a message is safe merely because it is absent from a threat feed.

## Operator evidence required before production

1. Complete the deployment checklist in [PHASE_7_DEPLOYMENT_RUNBOOK.md](PHASE_7_DEPLOYMENT_RUNBOOK.md) for the actual host and deployment topology.
2. Run the health check using the deployed database and model directory; retain the redacted JSON result.
3. Create a backup to the real configured destination, restore it to an isolated path, verify SQLite integrity and application-level record counts, and record operator/date/result.
4. Confirm authentication/authorization, secret provisioning, TLS termination, network egress restrictions, file permissions, backup encryption/access, retention schedule and incident-response ownership.
5. Configure external metrics, dashboards, alert routing and SLOs; demonstrate an alert using a safe test signal.
6. Approve an immutable independent validation dataset before any false-positive tuning or calibration work.

## Release decision

**Phase 7 is not complete and Digital Kavach is not certified production-ready.** Repository-level security and persistence safeguards are implemented and CI passed. The remaining gates require data approval and a real deployment environment; closing them without that evidence would be misleading.
