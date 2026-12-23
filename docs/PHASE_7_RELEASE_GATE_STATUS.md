# Phase 7 release-gate register

**Snapshot:** 2026-12-23  
**Branch:** `phase-7/production-hardening`  
**Latest reviewed commit before this register:** `9094e044e65030d3fa8404dac02a1ab4eb1cec18`

This register separates repository work that can be implemented and tested in CI from evidence that requires a real deployment or a lawful, independent dataset. A green CI run is not proof of detection quality or production security.

## Gate status

| Gate | Status | Evidence / remaining action |
|---|---|---|
| 7.1 Architecture and threat-boundary record | Implemented | Validation record and production-hardening plan describe inputs, model trust, offline URL scanning, persisted data and release blockers. |
| 7.2 Message false-positive reduction | Blocked by data | A strict human-reviewed public-source CSV audit is implemented. No independent corpus has been supplied or approved; do not tune on synthetic-only examples. |
| 7.3 Independent English/Hindi/Marathi/Hinglish validation | Tooling implemented; data blocked | The CSV workflow requires all four languages in separate calibration and untouched test partitions, source revision/licence fields and human approval. No qualifying corpus is present. |
| 7.4 Calibration and thresholds | Calibration tooling implemented; execution blocked by data | A Platt score-calibration workflow, Brier/ECE/log-loss reports and threshold tables are implemented. Promotion is hash-bound and requires both Brier and ECE to improve on the untouched test split. No real calibration run is possible until the reviewed corpus exists. |
| 7.5 URL and input security | Implemented in repository | Bounded inputs, model path validation and adversarial URL regression tests are present. URL scanner remains offline and does not visit, resolve or redirect submitted URLs. |
| 7.6 Privacy, backup, restore and retention | Code implemented; operational drill pending | Privacy-safe prediction logs, verified SQLite backup/restore utilities and opt-in retention utility have automated tests. A deployment operator must still execute and record a restore drill against the actual backup destination and permissions. |
| 7.7 Model supply-chain and operational monitoring | Local monitoring implemented; operational test pending | Loopback-only Windows dashboard, aggregate metrics and transition-based SMTP alerts are implemented. SMTP delivery, scheduled startup, backup-age monitoring, alert rehearsal and model rollback rehearsal still require the user's Windows environment. Hash-verified model release archive/rollback commands and integrity tests are implemented. |
| 7.8 Final verification | CI passed for reviewed SHA; release blocked | The earlier Phase 7 baseline SHA `9db9abc7340fb4340433a6956e166701d0a1c862` passed the four-job Windows/Ubuntu × Python 3.11/3.12 matrix (push run #320). New dashboard, validation and calibration changes have been committed after that run and require a fresh CI result. |

## Why the data gates remain blocked

The existing message data includes English SMS spam and synthetic Indian-language examples. The reviewed public candidates have publisher-declared licence/size claims but still require immutable revision capture, exact licence review, row-level source and label checks, PII screening, exact/near-duplicate family analysis and reviewer sign-off. None is approved as independent evaluation data.

Do not fabricate messages, use synthetic rows as independent real-world validation, or treat a dataset's licence badge as a complete legal assessment. Do not infer that a message is safe merely because it is absent from a threat feed.

## Operator evidence required before production

1. Complete the deployment checklist in [PHASE_7_DEPLOYMENT_RUNBOOK.md](PHASE_7_DEPLOYMENT_RUNBOOK.md) for the actual host and deployment topology.
2. Run the health check using the deployed database and model directory; retain the redacted JSON result.
3. Create a backup to the real configured destination, restore it to an isolated path, verify SQLite integrity and application-level record counts, and record operator/date/result.
4. Start `scripts/local_monitor.py` on Windows, verify the loopback dashboard, configure SMTP via environment variables and demonstrate both failure and recovery emails.
5. Prepare the public-source reviewed CSV, run the validation audit, obtain manual provenance/licence/PII sign-off, then run calibration against the untouched test split.
6. Confirm local Windows account permissions, secret provisioning, loopback-only binding, file permissions, backup encryption/access, retention schedule and incident-response ownership. Cloud TLS/API controls are not in scope for loopback-only local use.
7. Define local operational targets, scheduled monitor startup and alert owner; demonstrate alert delivery using a safe test signal.
8. Approve an immutable independent validation dataset before any false-positive tuning or calibration work.

## Release decision

**Phase 7 is not complete and Digital Kavach is not certified production-ready.** Local dashboard, email-alert, validation-audit and score-calibration tooling have been added, but the latest changes still need CI and Windows-host verification. Independent labelled data, calibration execution, actual restore drill, SMTP delivery and rollback rehearsal remain open.
