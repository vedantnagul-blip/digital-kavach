# Digital Kavach — Phase 1 Baseline Audit

**Audit date:** 2026-12-26  
**Repository:** `vedantnagul-blip/digital-kavach`  
**Audited branch / commit:** `main` / `3892c975bd1f41a56d4f9583f728fd04306e9ea2`  
**Audit work branch:** `audit/phase-1-baseline-2026-12-26`  
**Decision:** Development/validation only — not approved for production.

## 1. Executive result

The repository baseline and principal runtime, model, training, dataset, verdict, health-check, CI, documentation and release-readiness paths have been inspected at the commit above. The project is a modular Python monolith with a rules-first offline scan path and optional local ML. No code or model files were changed during this audit.

The source tree has 204 tree entries (180 tracked files), including 39 Python test files. The tracked model directory contains three metadata JSON files and a placeholder, but **no executable `.joblib` model artifacts**. There is no Category model metadata file. The raw and processed dataset directories contain placeholders; three synthetic Indian message CSVs are committed, while the independent validation CSVs are templates only.

Three GitHub Actions runs associated with the audited commit completed successfully: two Python test runs and one source ZIP build. The test workflow defines a Windows/Ubuntu × Python 3.11/3.12 matrix and runs the dataset audit. These are CI results only; this audit did not execute pytest locally, train models, or perform a Windows deployment acceptance drill.

**Phase 1 disposition:** baseline evidence gathering is substantially complete, and the material source-backed blockers are recorded below. Phase 1 is **not fully closed** because the exact original DK-001–DK-060 text could not be recovered for a trustworthy item-by-item crosswalk, the requested 340+ dimension checklist has not been individually evidenced, and local runtime/test execution was not available through the read-only repository inspection. Do not represent those items as completed.

## 2. Verified repository inventory

| Area | Verified state |
|---|---|
| Main baseline | `3892c975bd1f41a56d4f9583f728fd04306e9ea2` |
| Tracked tree | 204 entries; 180 files |
| Test suite | 39 Python test files |
| Model binaries | 0 tracked `.joblib` files |
| Model metadata | URL, Message and Brand metadata; no Category metadata |
| Data/raw | `.gitkeep` only |
| Data/processed | `.gitkeep` only |
| Data/synthetic | Three CSVs: Indian scam messages, hard negatives and synthetic holdout |
| Data/validation | Message and temporal-URL templates; no approved independent corpus |
| CI | Windows/Ubuntu × Python 3.11/3.12 configured |
| Local test execution | Not run in this audit |
| Model training | Not run |
| Production acceptance | Not demonstrated on the operator's Windows host |

## 3. Confirmed and material findings

Severity meanings: **P0** blocks trustworthy verdicts or safe operation; **P1** blocks production-quality claims or materially limits detection; **P2** requires architectural, maintenance or documentation improvement.

| ID | Severity | Finding and evidence | Required disposition |
|---|---|---|---|
| P1-01 | P0 | `models/prediction.py::predict_proba` and `predict_proba_features` return zero scores when the model is missing or inference raises. The caller cannot distinguish “model unavailable”, “model failed” and a genuine low score from this return value alone. | Introduce typed inference outcomes (available, unavailable, failed, invalid output); never translate failure into benign evidence. |
| P1-02 | P1 | A clean tracked checkout has no URL, Message or Brand `.joblib` files. Metadata is not an executable model. | Make rule-only mode and model readiness explicit in CLI/API/UI; provide trusted local provisioning and hash verification. |
| P1-03 | P1 | Category is described in the four-model architecture, but the tracked model directory has no Category metadata or binary. The runtime status code checks for Category but that does not prove an implementation/artifact exists. | Decide whether Category is an implemented specialist or a future capability; document and test that boundary. |
| P1-04 | P1 | Current URL metadata records a 20% grouped test split only; current trainer creates train/validation/test domain-group splits and Tranco controls. Message metadata records a random stratified split while current trainer uses grouped message splitting. | Regenerate metadata with the exact trainer revision, data hashes, split manifest and selected model hash; quarantine stale reports. |
| P1-05 | P1 | Current metadata JSON does not carry the same nested provenance shape written by the current trainer. | Validate metadata schema/version and bind artifact, dataset, preprocessing and code hashes. Reject incompatible metadata. |
| P1-06 | P1 | Raw and processed dataset directories are placeholders. Training expects external files such as URL datasets and controls that are not present in the tracked clean tree. | Add a reproducible data preflight and lawful acquisition manifest; never imply a clean clone can retrain immediately. |
| P1-07 | P1 | The bundled Indian-language message examples are synthetic; the message metadata explicitly warns against real-world accuracy claims. | Keep synthetic data for development only; obtain an independently sourced, reviewed and licensed corpus. |
| P1-08 | P1 | The independent message and temporal URL validation CSVs are templates, not populated approved corpora. | Keep calibration and untouched test partitions empty until human review, provenance, licence and PII checks pass. |
| P1-09 | P0 | The public verdict contract is still primarily SAFE / UNVERIFIED / SUSPICIOUS / SCAM. It does not implement the requested complete set including SAFE_WITH_LIMITED_EVIDENCE, INSUFFICIENT_EVIDENCE, INVALID_INPUT and ANALYSIS_FAILED. | Design a versioned verdict state machine and migrate every consumer atomically with compatibility tests. |
| P1-10 | P0 | `_validate_scan_input` runs before the try/except boundary in `scan_url` and `scan_message`; invalid type/oversize inputs can raise instead of returning a typed INVALID_INPUT result. | Put input validation behind a typed public boundary; keep programmer errors distinct from invalid user input. |
| P1-11 | P0 | Message scans with no matched evidence can be labelled SAFE even when the Message model is unavailable on a clean checkout. | Replace absolute-sounding SAFE with an evidence-limited state unless a defined coverage/readiness policy justifies SAFE. |
| P1-12 | P1 | URL/domain unknowns are already mapped to UNVERIFIED when there is no positive allowlist; message verdict semantics are not equally conservative. | Unify verdict semantics across URL, message, QR, UPI and future detectors. |
| P1-13 | P1 | `EvidenceAggregator` maps a numeric score to a verdict and records uncertainty, but does not define the full requested failure/insufficient-evidence state machine. | Make the decision layer consume typed evidence availability and analysis status, not only a scalar score. |
| P1-14 | P1 | Shared `Signal` and `DetectionResult` structures exist, but there is no demonstrated formal detector interface/capability contract across URL, Message, Brand and UPI functions. | Define a common detector protocol, typed input/output, capability declaration and error semantics. |
| P1-15 | P1 | `RiskEngine` currently performs orchestration, evidence scoring, verdict selection, explanation and output assembly. | Separate orchestration, scoring, decision policy and explanation incrementally without replacing the modular monolith. |
| P1-16 | P1 | Evidence aggregation records groups and model outputs, but evidence records do not yet establish the full requested versioned contract for freshness, reliability, provenance, correlation and expiry. | Add schema-versioned evidence metadata and deterministic serialization. |
| P1-17 | P1 | Message language handling is phrase/rule coverage, not general language identification or demonstrated language understanding. | Add language-aware evaluation and explicit unsupported/low-coverage handling; do not overstate multilingual capability. |
| P1-18 | P1 | URL scanning is deliberately offline: no live DNS, WHOIS/domain age, TLS, redirect-chain or target-page inspection in the default scan path. | Preserve offline default. Treat any later opt-in enrichment as isolated, SSRF-safe and separately disclosed. |
| P1-19 | P1 | Threat intelligence depends on locally collected feeds and snapshots. No feed hit is not evidence of safety; freshness is not equivalent to a current live lookup. | Expose feed status, last successful update, age, source class and availability in scan context. |
| P1-20 | P1 | UPI deep-link parsing and QR-payload text/URL routing exist, but this is not equivalent to image-based QR decoding, payment screenshot analysis or full payment-app verification. | Document the supported input boundary; add image/OCR capabilities only as separately tested ingestion adapters. |
| P1-21 | P1 | The repository does not demonstrate specialist detectors for the full requested email, APK, attachment, phone/campaign and other channel taxonomy. | Create a capability matrix; implement each specialist only with a typed detector contract and validated evidence. |
| P1-22 | P1 | Brand model metadata says it is trained entirely on synthetic `.example` lookalikes and must remain auxiliary. | Keep weak corroboration only; never allow this model alone to issue SCAM. |
| P1-23 | P1 | `healthcheck.py::check_models` checks filenames and JSON parseability, not actual deserialization, inference, artifact hash or schema compatibility. | Split process health from model readiness; validate trusted artifacts in a controlled health-check mode. |
| P1-24 | P1 | Health-check metadata lookups use top-level `model_sha256` and `dataset_sha256`, while the current trainer writes these under `training_provenance`. | Align the schema and add tests for the exact current metadata format. |
| P1-25 | P1 | A database-only health check with zero models reports overall `ok`; this is intentionally tested. It can be misread as “all detection models ready”. | Report explicit degraded/rule-only status and per-model readiness separately from database liveness. |
| P1-26 | P1 | `load_model` verifies the model hash only when the nested expected hash is present; absent hash metadata does not prevent joblib deserialization. | Require trusted artifact provenance before loading; make the trust policy explicit and test tampered/unsigned artifacts. |
| P1-27 | P1 | `joblib.load` deserializes executable Python object graphs; loading untrusted artifacts is unsafe even when path traversal is blocked. | Accept artifacts only from controlled training/release channels and verify hashes before deserialization. |
| P1-28 | P2 | `requirements.txt` is range-based and no lock file or pinned production dependency set is present in the tracked tree. | Add a reproducible dependency lock and automated vulnerability/supply-chain review. |
| P1-29 | P2 | Dependencies such as DNS/WHOIS are declared, but the documented scan path does not perform live DNS/WHOIS. | Remove unused dependencies or clearly identify collection/admin-only use; do not infer a feature from a package. |
| P1-30 | P1 | Existing historical reports and metadata are committed snapshots; some documentation baselines are older than current main. README, algorithm inventory/gaps, detection pipeline and release register contain stale baseline SHAs. | Stamp audit artifacts with exact commit, generation time, input hashes and status; regenerate after source changes. |
| P1-31 | P1 | PR #1 is 235 commits behind current main and 2 commits ahead; comparison is diverged. It contains useful URL/message regressions but also verdict changes and many files that require selective reconciliation. | Do not merge the branch wholesale. Cherry-pick/reimplement reviewed changes on a fresh branch with current-main regression tests. |
| P1-32 | P1 | CI is green on the audited commit, but local test execution, model-backed integration tests, real feed availability and Windows host acceptance were not demonstrated by this audit. | Record exact CI job results and run local/host acceptance before release sign-off. |
| P1-33 | P1 | Current message model historical metadata includes a 14-row synthetic holdout and a 20% false-positive rate on that holdout. | Do not use this metric as real-world performance; expand reviewed holdout and report confidence intervals. |
| P1-34 | P1 | URL model metrics come from historical PhiUSIIL and Tranco controls; Tranco is popularity data, not verified benign ground truth. | Preserve this distinction in all UI/reporting and add independent temporal/external validation. |
| P1-35 | P2 | The source registry includes datasets/feeds with distinct licences and restrictions; OpenPhish community feed is non-commercial and URLhaus requires an auth key and use-term review. | Enforce source-level policy gates in collection/training; do not assume public access means commercial training permission. |
| P1-36 | P2 | I4C/NCRP public advisories are narrative guidance, not a public real-time complaint API or structured verified incident dataset. | Use advisories for taxonomy/research only; never claim private complaint access or automatic ground truth. |
| P1-37 | P1 | Current risk score and confidence are heuristic evidence-ranking values, not calibrated fraud probabilities. | Keep labels explicit; calibrate only on independent representative data. |
| P1-38 | P1 | The current architecture has positive controls worth preserving: unknown domains are not automatically malicious, HTTPS is not treated as proof of safety, sender format is informational, and threat-feed categories are kept distinct. | Preserve these invariants as migration regression tests. |

## 4. Legacy DK-001–DK-060 crosswalk status

The earlier working register grouped the IDs as follows: DK-001–DK-018 (model/reliability/verdict), DK-019–DK-036 (specialist capabilities), DK-037–DK-046 (URL/threat intelligence), and DK-047–DK-060 (data/testing/health-check/deployment).

The exact original 60 item titles and wording were not available in the repository tree or retrievable audit context at the time this report was prepared. Therefore **this report does not falsely claim an exact one-to-one DK ID verification**. The P1 findings above are the source-backed corrected findings. The legacy DK register must be attached or recovered before marking each original ID confirmed, invalidated, resolved or not applicable.

## 5. Architecture assessment

The current project should remain a modular monolith. The existing packages already provide useful separation:

- `detection/`: message, URL, domain, brand, UPI and evidence logic.
- `features/`: text, URL and domain feature extraction.
- `models/`: training, inference, evaluation and model release helpers.
- `datasets/` and `threat_intelligence/`: source registry, collection, cleaning and feed quality.
- `database/`: SQLite persistence and local threat index.
- `scripts/`: operator and data workflows.
- `app.py` / `main.py`: presentation and CLI entry points.

Target boundary (incremental migration, not a rewrite):

1. **Ingestion and normalization** — typed inputs, size limits, source/channel metadata.
2. **Detector protocol** — URL, message, UPI, QR payload, brand, email, APK and future specialists.
3. **Evidence contract** — version, source, timestamp, freshness, reliability, confidence semantics, correlation key and raw-data minimization.
4. **Decision policy** — score plus explicit availability/uncertainty/error states; no implicit SAFE fallback.
5. **Explanation/presentation** — deterministic user explanation and recommended action, separate from scoring.
6. **Evaluation and governance** — dataset registry, split manifests, model cards, validation reports, security and release gates.

No microservices, Kubernetes or hosted AI dependency is justified by this audit. Core detection remains local/offline and can use rules plus models trained locally by the project.

## 6. Priority order after Phase 1

**P0 — verdict correctness**
1. Introduce explicit scan outcomes for invalid input, analysis failure, insufficient evidence and limited-evidence safe outcomes.
2. Stop converting missing/failed model inference into an indistinguishable zero score.
3. Make every detector path and CLI/UI consumer preserve failure and availability states.

**P1 — model and data integrity**
4. Establish a versioned model metadata schema with required hashes and compatibility checks.
5. Reconcile current trainer split strategy with historical model metadata; retrain only after data provenance is ready.
6. Build a lawful dataset manifest and clean-checkout training preflight.
7. Acquire and human-review independent English, Hindi, Marathi and Hinglish validation data; keep test data untouched.

**P1 — architecture and capabilities**
8. Define detector protocol and versioned evidence contract.
9. Separate RiskEngine orchestration from scoring, verdict policy and explanation.
10. Add capability matrix for specialist channels; do not claim QR image, email, APK or attachment analysis without implementations and tests.

**P2 — operational hardening**
11. Fix health-check metadata schema traversal and distinguish database liveness from model readiness.
12. Lock dependencies and add supply-chain checks.
13. Regenerate stale audit docs from the current commit.
14. Reconcile PR #1 selectively; do not merge the diverged branch.

## 7. Evidence and verification boundary

Verified from GitHub source/API at the stated commit:
- Main branch SHA and tracked tree inventory.
- Runtime/model/training/health-check source paths listed in this report.
- Dataset registry and validation template presence.
- CI workflow matrix and three completed Actions runs associated with the commit.
- PR #1 divergence statistics and changed-file list.

Not performed:
- No local clone or local pytest execution.
- No model training or model-backed inference benchmark.
- No external dataset download, licence/legal sign-off or row-level manual review.
- No live URL/DNS/WHOIS/redirect/page scan.
- No Windows deployment, backup/restore, SMTP or rollback drill.
- No full 340+ dimension evidence checklist.
- No exact item-by-item DK-001–DK-060 crosswalk.

**Release decision remains NOT APPROVED FOR PRODUCTION.** A green CI result is not independent scam-detection validation.
