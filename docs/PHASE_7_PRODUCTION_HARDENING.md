# Phase 7 — Real-World Validation & Production Hardening

## Objective

Reduce deployment risk and establish evidence-based release gates for Digital Kavach. This phase does not claim production readiness merely because CI passes. The project remains offline-first and uses locally trained models; no paid AI API or cloud inference is introduced.

## Work plan and acceptance criteria

### 7.1 Production-readiness baseline
- Record the current architecture, exposed inputs, network boundaries, persisted data, model-loading trust boundary and known release blockers.
- Turn every identified blocker into a testable task below.
- Do not label the system production-ready until all release gates are satisfied.

### 7.2 Message false-positive reduction
- Investigate safe banking, payment, OTP, delivery and government-notice messages incorrectly flagged as scams.
- Keep source datasets and labels traceable; do not silently relabel examples.
- Report false positives and false negatives separately.
- Do not tune against the final untouched holdout.

### 7.3 Independent multilingual validation
- Add or document legally usable, independently labelled English, Hindi, Marathi and Hinglish examples.
- Record provenance, licence/terms, collection date, label definitions and reviewer process.
- Keep synthetic data clearly separated from real-world data.
- If representative data is unavailable, report the gap rather than fabricate validation.

### 7.4 Model calibration and decision thresholds
- Evaluate calibration on a validation partition, not the final test set.
- Report calibration diagnostics and threshold-specific precision, recall, FPR and FNR.
- Keep model scores described as risk signals unless statistical calibration is demonstrated.

### 7.5 URL and input security
- Test IDN/homoglyphs, IPv4/IPv6, user-info, unusual ports, malformed encodings, trailing dots, shorteners and nested URL strings.
- Preserve the offline scan boundary: submitted URLs must not be visited, resolved or redirected during scanning.
- Bound input sizes and handle malformed input without crashes.

### 7.6 Privacy and persistence
- Review whether raw message content is stored or logged.
- Prefer metadata/evidence summaries over raw message retention by default.
- Add database backup/restore and corruption-recovery tests.
- Document retention and deletion behaviour.

### 7.7 Model supply-chain and operations
- Extend model manifests with dataset licence/provenance and preprocessing/code version information.
- Treat joblib artifacts as trusted executable inputs; never load untrusted model files.
- Add dependency/security checks and resource-bound tests where practical.
- Document safe model update and rollback procedures.

### 7.8 Final verification and release decision
- Run the complete test suite on Windows and Ubuntu with supported Python versions.
- Run reproducible training/evaluation where data terms permit.
- Publish limitations and unresolved findings.
- A release is blocked by unresolved critical/high security issues, missing provenance, or unrepresentative validation being presented as real-world accuracy.

## Working method

Complete one task at a time on the Phase 7 branch. Run focused tests, then the full regression suite. Fix failures and rerun. Open a pull request for review; merge only after required checks pass. Do not commit private messages, credentials, raw restricted datasets or model artifacts.

## Operational evidence and release gate tracking

- Use [Phase 7 release-gate status](PHASE_7_RELEASE_GATE_STATUS.md) as the canonical evidence-based status register.
- Use [Phase 7 deployment security and operations runbook](PHASE_7_DEPLOYMENT_RUNBOOK.md) to record environment-specific controls, restore drills, monitoring and rollback sign-off.
- Repository tests cannot complete real deployment checks or supply independent human-labelled multilingual data. Keep those gates blocked until the required evidence exists.
