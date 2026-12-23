# Phase 7 deployment security and operations runbook

This runbook is intentionally an operator checklist. The selected Phase 7 target is a local Windows computer with SQLite. A loopback-only dashboard and transition-based SMTP alert sender are now provided; neither is a substitute for a remotely hosted, authenticated production service. Cloud/server controls are not applicable to this local-only target and must be re-audited if the topology changes.

## A. Before deployment

Record the environment-specific values in the deployment team's private operations system, not in this repository:

- Environment name, owner, region and data residency requirements.
- Host/VM/container identity and operating-system patch owner.
- Service account identity; run as a dedicated non-root account.
- API exposure, ingress, egress and firewall policy.
- TLS termination point and certificate renewal owner.
- Authentication and authorization model for every non-public endpoint.
- Secret manager location, access policy and rotation owner.
- Database path, backup destination, encryption-at-rest and restore operator.
- Model artifact source, immutable release identifier and SHA-256 hashes.
- Retention period, deletion owner and incident-response contact.

Never put credentials, real user messages, personal URLs or raw restricted datasets in Git, CI logs, issue comments or this runbook.

## B. Host and process controls

- [ ] Use a dedicated least-privilege service account; do not run as administrator/root.
- [ ] Make source code and model artifacts read-only to the runtime process where possible.
- [ ] Give write access only to explicitly required database, temporary and log directories.
- [ ] Keep model artifacts in a trusted, access-controlled directory. Joblib is executable deserialization; never load user-uploaded or unverified artifacts.
- [ ] Restrict inbound traffic to required ports and trusted callers.
- [ ] Deny unnecessary outbound network access. URL scanning must remain offline and must not fetch submitted URLs.
- [ ] Set CPU, memory, process and request-size limits at the process/container and ingress layers.
- [ ] Keep operating system, Python and dependencies patched; review vulnerability findings before each release.
- [ ] Disable debug mode and avoid exposing tracebacks, environment variables or filesystem paths to callers.

## C. Secrets and identity

- [ ] Use a managed secret store or platform secret injection; do not commit secrets or bake them into images.
- [ ] Grant each service only the secrets it needs.
- [ ] Rotate credentials on a documented schedule and after suspected exposure.
- [ ] Require authentication and authorization for administrative, training, model-update and database-maintenance operations.
- [ ] Record administrative actions without logging secret values or submitted detection content.

## D. Data and privacy

- [ ] Confirm the lawful basis, purpose, notice and retention policy for every category of data processed.
- [ ] Keep raw message/URL content out of routine logs and analytics.
- [ ] Restrict prediction-log access and apply the configured retention policy.
- [ ] Encrypt backups and restrict access to the backup destination.
- [ ] Test deletion and backup lifecycle behaviour under the applicable policy.
- [ ] Never use private SMS, WhatsApp or email content for training without an appropriate lawful basis, consent where required, and a documented data-governance review.

## E. Backup and restore drill

Repository commands:

```powershell
python scripts/backup_database.py --output <secure-backup-path>
python scripts/restore_database.py --backup <secure-backup-path> --output <isolated-restore-path>
python scripts/healthcheck.py --db-path <isolated-restore-path> --models-dir <trusted-model-directory>
```

Operator procedure:

1. Confirm the destination is encrypted, access-controlled and has sufficient free space.
2. Create a backup using the online backup utility.
3. Restore to an isolated path; never overwrite the live database during a drill.
4. Run SQLite integrity and application schema checks on the restored copy.
5. Compare expected application-level record counts and key invariants without exporting message text or personal data.
6. Record date, operator, source database identifier, backup hash, restored database hash, integrity result, duration and any deviations in the private operations log.
7. If restore fails, stop release and investigate before retrying.

A CI test of backup/restore code is not a substitute for this environment-specific drill. Run the commands on the actual Windows host and record the restored copy's integrity and application-level row counts.

## F. Local Windows dashboard and email alerts

Start the local dashboard from PowerShell:

```powershell
python scripts/local_monitor.py --db-path data/processed/digital_kavach.db --models-dir models/saved
```

Open `http://127.0.0.1:8765/`. The `/health` and `/metrics` endpoints return redacted health state and aggregate counts. The dashboard deliberately binds to loopback only and refuses non-loopback bind addresses because it has no login or TLS layer.

Configure SMTP in the process environment (never commit these values):

- `DK_SMTP_HOST`, `DK_SMTP_PORT` (587 STARTTLS or 465 implicit TLS)
- `DK_SMTP_FROM`, `DK_SMTP_TO` (comma-separated recipients)
- `DK_SMTP_USER`, `DK_SMTP_PASSWORD` when the relay requires authentication

The monitor sends email only when the health status changes, including initial failure and recovery. Start it with a monitored SMTP mailbox and test alert delivery before relying on it. Missing SMTP configuration leaves the dashboard working but email alerts are not delivered. The monitor reports aggregate prediction counts only and never selects raw message text, URLs, sender IDs or evidence.

## G. Monitoring and incident response

At minimum, the deployment must expose privacy-safe operational metrics:

- Request counts and response latency by endpoint.
- Error and timeout rates.
- Process memory/CPU and restart counts.
- Database integrity/availability and backup age/result.
- Model version/hash currently loaded and model-load failures.
- Detection verdict counts as aggregate totals only, with no raw message, URL, sender or evidence payloads.

Set explicit service-level objectives and alert thresholds with an owner. Route alerts to a monitored channel. Test alert delivery before launch. Document incident severity, triage owner, containment, evidence preservation, user notification and recovery steps.

Do not expose raw inputs, personal identifiers or full prediction evidence in dashboards, traces or alert payloads.

## H. Model update and rollback

1. Accept model files only from the controlled training/release pipeline.
2. Before replacing the active model, archive the complete current model set with a unique immutable release ID:
   `python scripts/archive_model_release.py --release-id <known-good-release-id>`
3. Verify model SHA-256 and matching metadata before deployment.
4. Review dataset hashes, source/licence record, code commit, Python/library versions and evaluation report.
5. Stage the new model in a non-production environment and run smoke/regression tests.
6. On elevated errors or regression, restore the archived release. The rollback command verifies every archived SHA-256 and snapshots the currently active files first:
   `python scripts/rollback_model_release.py --release-id <known-good-release-id>`
7. Record the change, approver, model hash, pre-rollback snapshot ID and rollback result.
8. Rehearse the archive/rollback sequence on the Windows host before production use.

Never accept a model artifact uploaded by an end user or downloaded from an untrusted URL.

## I. Sign-off

Complete this checklist only against a named, deployed environment. Record each item as Pass, Fail or Not Applicable with evidence and reviewer. Any unresolved critical/high security issue blocks production release. A blank checklist is not evidence of compliance.

## J. Multilingual validation and calibration

Prepare the CSV using `data/validation/message_validation_template.csv`, split records into `calibration` and untouched `test` partitions, and obtain human approval for every row. Use only public-source material whose exact licence permits the intended use. The audit rejects synthetic rows and requires English, Hindi, Marathi and Hinglish in both partitions:

```powershell
python scripts/audit_message_validation.py data/validation/reviewed_public_messages.csv
python scripts/calibrate_message_model.py data/validation/reviewed_public_messages.csv
```

Calibration produces a candidate report and calibrator. Promote only after a human data-governance sign-off and only when Brier score and expected calibration error both improve on the untouched test split:

```powershell
python scripts/calibrate_message_model.py data/validation/reviewed_public_messages.csv --promote --approval data/validation/approval.json
```

The audit does not prove representativeness or source independence; reviewers must separately inspect provenance, licence, PII and near-duplicate families. Promotion requires a separate approval JSON bound to the exact CSV SHA-256, with all review attestations explicitly true. No calibration run can be reported until a real reviewed corpus is supplied.
