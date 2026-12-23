# Phase 7 implementation and validation record

## Implemented on the Phase 7 branch

### 7.1 Production-readiness baseline
- Added the Phase 7 plan and explicit release gates in this document set.
- CI runs for `phase-7/**` branches on Windows and Ubuntu with Python 3.11 and 3.12.
- The production security audit is still open: deployment identity, host permissions, secret provisioning, backup destination access, network egress policy and incident-response ownership must be reviewed for the actual deployment environment. Repository-level tests cannot verify these deployment controls.

### 7.5 Input and model-loading security
- Public message, URL, QR and auto-scan paths reject non-string values and enforce bounded input sizes before detector/model work.
- Model artifact identifiers are restricted to simple names; path traversal and path escape attempts are rejected before joblib loading.
- URL scanning remains offline: the scanner does not visit URLs, resolve DNS or follow redirects.
- Regression tests cover oversized input, malicious model names, IDN/punycode, Unicode-dot, IPv4/IPv6, unusual ports, user-info, malformed encodings and nested URL strings.

### 7.6 Privacy and persistence
- PredictionLog stores verdict, score, confidence, evidence summaries and model version, not the submitted raw message or URL.
- Added `python scripts/backup_database.py --output <backup-path>`.
- The backup utility uses SQLite's online backup API, checks database integrity, and only publishes a verified backup file.
- Added `python scripts/restore_database.py --backup <backup-path> --output <database-path>`; restore verifies source and restored database integrity and table count before atomically replacing the destination.
- Automated tests verify backup and restore contents, integrity, missing-source handling, same-path rejection and corrupt-backup preservation.

### 7.7 Model supply-chain and operational monitoring
- Documented the model-artifact trust boundary: joblib files are executable serialized objects and must only be loaded from trusted project-controlled artifacts.
- The model loader rejects path traversal names.
- Training provenance records include dataset hashes, model hash, random seed and core runtime/library versions.
- Added `python scripts/healthcheck.py`: read-only SQLite integrity/schema check and model-artifact metadata-presence check.
- Health checks never deserialize joblib artifacts and never read or print message text, URLs, sender identifiers or prediction evidence.
- Added automated tests for healthy, missing and corrupt databases and missing model metadata.
- This is an operational health-check baseline, not a full metrics/alerting platform. External alert delivery, service-level objectives and production dashboards remain deployment work.

## Additional privacy controls

- Added an explicit, opt-in prediction-log retention utility: `python scripts/prune_prediction_logs.py --older-than-days 90` previews expired rows; add `--apply` to delete. The utility bounds retention periods and tests verify preview-only behaviour, deletion scope and invalid inputs. No automatic deletion is enabled, so operators must choose and schedule a policy appropriate to their jurisdiction and deployment.

## Validation gaps that remain release blockers

### 7.2 and 7.3 — message false positives and independent multilingual data
The current committed Indian-language/Hinglish examples are synthetic. The repository does not yet contain enough independently collected, human-labelled English, Hindi, Marathi and Hinglish traffic to establish real-world false-positive or false-negative rates. Do not create fake examples and call them independent evidence. Add data only after recording:
- publisher/source and collection date;
- licence and permitted use/redistribution terms;
- language and code-switching labels;
- scam/safe label definition and reviewer process;
- deduplication and template/family grouping;
- consent/privacy handling and removal of personal data.

Keep any new independent dataset separate from training until its terms and labels are reviewed. Evaluate it once as an untouched external set.

### 7.4 — calibration
Existing model scores are diagnostic signals. Sigmoid-mapped decision margins are not calibrated probabilities. No probability calibration claim is made in this phase record. A proper calibration task requires a sufficiently large, representative validation set, a frozen untouched test set, calibration plots/Brier score and threshold-specific precision, recall, FPR and FNR.

### 7.8 — release decision
Passing CI proves that the committed tests pass on the stated matrix; it does not establish real-world detection accuracy, comprehensive security, or production readiness. Before production use, the independent multilingual validation and calibration gaps above must be closed, and a deployment-specific security review and restore drill must be recorded.

## Commands

Run the read-only operational health check:

```powershell
python scripts/healthcheck.py
```

Create a verified SQLite backup:

```powershell
python scripts/backup_database.py --output data/backups/digital_kavach_backup.sqlite3
```

Run the Phase 7 security and operational tests:

```powershell
python -m pytest -q tests/test_phase7_security_backup.py tests/test_phase7_retention.py tests/test_phase7_healthcheck.py
```

Run the full suite and dataset audit:

```powershell
python -m pytest -q tests
python scripts/audit_datasets.py
```


## Release gate register and deployment runbook

The current task-by-task status and the distinction between repository evidence and deployment/data-dependent evidence are maintained in [PHASE_7_RELEASE_GATE_STATUS.md](PHASE_7_RELEASE_GATE_STATUS.md). Environment-specific security, backup/restore drill, monitoring and rollback procedures are in [PHASE_7_DEPLOYMENT_RUNBOOK.md](PHASE_7_DEPLOYMENT_RUNBOOK.md). Do not mark deployment-only checks complete based on CI.


## Local Windows monitoring and multilingual validation tooling

Added `scripts/local_monitor.py` for a loopback-only dashboard and SMTP status-transition alerts. The dashboard reads aggregate SQLite counts only; it does not select message bodies, URLs, sender IDs or prediction evidence. SMTP delivery and scheduled execution require verification on the user's Windows host.

Added `scripts/audit_message_validation.py` and `data/validation/message_validation_template.csv`. The audit requires public-source provenance, immutable revision, licence, human reviewer approval, both labels, all four languages in both calibration and untouched test splits, and no exact normalized duplicates. It is a schema/governance gate, not a proof of representativeness.

Added `scripts/calibrate_message_model.py` and model-hash-bound calibrator loading. Calibration is fit only on the designated calibration split and evaluated on the untouched test split. Promotion is optional and refused unless both Brier score and 10-bin expected calibration error improve. No real calibration has been run because no qualifying reviewed dataset is currently available.
