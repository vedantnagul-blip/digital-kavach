# Digital Kavach — Algorithm Gaps and Recommendations

**Audit baseline:** `main` at `e208071bdea3fdccc126dbd025a5c61b8f1d3115`.  
**Scope:** Findings are based on the tracked source tree and the implementation paths cited below. This is not a claim that every finding has been reproduced on a live deployment.

## Executive findings

1. The strongest implemented path is explainable, offline, rules-first message and URL analysis.
2. ML training and inference code exists, but the audited Git tree contains metadata JSON and `.gitkeep` only—not the `.joblib` binaries. A clean clone therefore cannot be assumed to run ML inference.
3. The tracked `data/raw/` and `data/processed/` directories contain placeholders, not the source/processed CSVs needed to reproduce training. Committed historical reports and model metadata are not a substitute for reproducible inputs.
4. Multilingual detection is phrase/rule coverage, not language identification or demonstrated multilingual generalization. Message-model metadata explicitly warns that most Indian-language examples are synthetic.
5. URL scanning is deliberately offline: no DNS, WHOIS/domain-age, TLS certificate, redirect, or target-page inspection occurs at scan time.
6. The risk engine's confidence is a heuristic indicator, not a calibrated probability of fraud.
7. The independent human-reviewed multilingual and temporal URL validation gates are templates/audit tooling, not proof that those validation corpora are already present.

## Critical

### C-01 — Model binaries are absent from the tracked main tree

- **Evidence:** The audited recursive tree contains `models/saved/.gitkeep` and three `.metadata.json` files, but no `message_model.joblib`, `url_model.joblib`, or `brand_model.joblib`. `models/prediction.py::available_models` enumerates `*.joblib`; `load_model` returns `None` when the artifact is absent.
- **Impact:** A clean checkout may run rule/KB detection but cannot be assumed to execute ML inference. Model metadata can make a project look trained even when the binary required for prediction is not present.
- **Root cause:** Model artifacts are not committed/distributed with this source tree (likely intentional due size/release policy); no required artifact download/release installation step is established by the tracked tree.
- **Recommendation:** Add a documented, hash-verified local model provisioning workflow. On startup, report model availability from the actual binary + metadata pair. Never display “model ready” based on metadata alone.
- **Files:** `models/prediction.py`, `models/saved/*.metadata.json`, `app.py`, `main.py`, `scripts/healthcheck.py`.
- **Regression tests:** Clean-clone/no-artifact status; metadata-only status; binary-without-metadata; corrupt binary; valid binary with matching metadata/hash; rule-only fallback.

### C-02 — Training cannot be reproduced from the committed clean tree alone

- **Evidence:** `data/raw/` and `data/processed/` contain `.gitkeep` placeholders in the audited tree. The trainer requires files such as `data/processed/url_dataset.csv`, `sms_messages.csv`, `indian_messages.csv`, `holdout_eval.csv`, and Tranco controls. Current committed synthetic CSVs are not a replacement for all those inputs.
- **Impact:** A new developer/CI clone cannot reproduce the historical model reports without separately collecting/cleaning data. Reported metrics are not independently reproducible from the checked-in inputs alone.
- **Root cause:** Raw and processed datasets are external/untracked, while the repository includes reports and model metadata from earlier runs.
- **Recommendation:** Publish a reproducibility manifest listing exact source revisions, license/usage terms, hashes, collection dates, and commands. Provide a lawful deterministic bootstrap for permitted datasets or a small redistributable benchmark. Keep restricted data out of Git but document how to obtain it.
- **Files:** `models/training/train_all.py`, `scripts/collect_data.py`, `scripts/clean_data.py`, `datasets/registry.py`, `data/README.md`, `data/validation/README.md`.
- **Regression tests:** A clean-checkout training preflight must enumerate missing inputs and fail clearly before partial training; provenance manifest must reconcile with actual files/hashes.

## High

### H-01 — Message model metadata appears stale relative to current trainer split strategy

- **Evidence:** `models/saved/message_model.metadata.json` records `stratified 80/20 random split`; current `models/training/train_all.py::_grouped_message_splits` uses `StratifiedGroupKFold` for train/validation/test partitions. Metadata reports an older 14-row holdout. The current trainer also records grouped split metadata and source/template grouping.
- **Impact:** Metadata can describe a different training run or code version than the current trainer. This weakens provenance and makes the saved metrics difficult to interpret.
- **Root cause:** Metadata artifact and training implementation are not guaranteed to have been generated from the same code revision.
- **Recommendation:** Regenerate models/metadata together from the current trainer and record the exact commit SHA, preprocessing version, source manifests, split manifest and model hash. Reject mismatched or incomplete metadata at model-load/status time.
- **Files:** `models/saved/message_model.metadata.json`, `models/training/train_all.py`, `models/prediction.py`.
- **Regression tests:** Metadata split strategy equals trainer's declared strategy; model SHA and source hashes verify; code commit is present and traceable.

### H-02 — URL model metadata does not fully document current training protocol

- **Evidence:** Existing URL metadata describes a GroupShuffleSplit test split, while current trainer uses registered-domain grouping for train/validation/test and separate Tranco validation/holdout controls with candidate selection guardrails.
- **Impact:** Historical URL metrics may not represent the current training pipeline.
- **Recommendation:** Regenerate metadata with exact train/validation/test/control counts, group hashes, selected candidate, validation guardrail outcomes and test-only metrics.
- **Files:** `models/saved/url_model.metadata.json`, `models/training/train_all.py::_grouped_url_splits`, `train_url_models`.
- **Regression tests:** Assert metadata schema and split manifest reflect the actual returned index sets.

### H-03 — Indian-language model generalization is not established

- **Evidence:** Message-model metadata warns that most Indian-language examples are synthetic. The KB contains multilingual phrases, but `features/text_features.py` performs phrase matching; no general language identification or language-specific independently validated model is called in the scan path.
- **Impact:** Hindi/Marathi/Hinglish performance may vary substantially on real, novel messages, transliteration, spelling variants and code-switching. English-dominant aggregate metrics can conceal poor language-specific recall or false-positive rates.
- **Recommendation:** Build an independently sourced, permission-cleared, human-reviewed corpus for English, Hindi, Marathi and Hinglish. Include native script, Romanized Hindi/Marathi, code-switching, spelling/noise variants and hard negatives. Report per-language precision/recall/FPR/FNR with confidence intervals and a locked holdout.
- **Files:** `data/validation/`, `scripts/audit_message_validation.py`, `features/text_features.py`, `models/training/train_all.py`.
- **Regression tests:** Require minimum reviewed examples per language and label; reject synthetic/unreviewed records; report per-language metrics and fail closed when sample thresholds are unmet.

### H-04 — URL detector has no live domain/host enrichment at scan time

- **Evidence:** `detection/url_detector.py` explicitly states no network access, page fetch or redirect following. `features/url_features.py` describes URL-string features only. `datasets/preprocessing.py` uses bundled PSL extraction, not live WHOIS/DNS.
- **Impact:** Newly registered domains, DNS reputation, redirect chains, certificate anomalies and page-level phishing forms are not directly observed during a scan. Offline threat feeds can also be stale.
- **Recommendation:** Keep offline mode as the safe default. If live enrichment is added later, isolate it behind explicit opt-in, strict timeouts, SSRF protections, no credential submission, safe redirect limits, privacy disclosure and a separate evidence class. Do not fetch arbitrary target pages in the default scan.
- **Files:** `detection/url_detector.py`, `features/url_features.py`, `datasets/preprocessing.py`, `threat_intelligence/`.
- **Regression tests:** Assert default scan makes zero outbound requests; if optional enrichment is introduced, test private-IP/localhost blocking, redirect loops, timeout and evidence provenance.

### H-05 — Current model evaluation artifacts are not independent real-world validation

- **Evidence:** `message_model.metadata.json` reports a 14-row synthetic holdout and warns about synthetic Indian-language examples. `brand_model.metadata.json` says the brand model was trained entirely on synthetic `.example` lookalikes. URL metadata uses historical PhiUSIIL data and Tranco popularity controls; the trainer itself warns Tranco is not verified safe ground truth.
- **Impact:** Excellent historical metrics do not establish present-day Indian scam performance, especially on new brands/domains or real multilingual messages.
- **Recommendation:** Separate development, validation, temporal test, and external independent evaluation. Include real benign controls and current confirmed malicious examples with provenance. Report base rates and calibration, not only accuracy/F1.
- **Files:** `models/saved/*.metadata.json`, `models/training/train_all.py`, `scripts/evaluate_models.py`, `data/validation/`.
- **Regression tests:** Require evaluation provenance and minimum independent support; prevent synthetic-only evaluation from being labelled production validation.

### H-06 — Confidence is a heuristic, not calibrated fraud probability

- **Evidence:** `detection/risk_engine.py::_combine` derives confidence from counts/evidence groups; module docstring says model outputs are bounded signals and not guaranteed real-world probabilities. Calibration helper exists only as an optional message-score transform.
- **Impact:** Users may interpret the displayed percentage as “probability this is a scam”.
- **Recommendation:** Rename UI label to “evidence confidence” or explain the heuristic prominently. Do not display as a probability. If probability calibration is desired, calibrate end-to-end verdict scores on representative independent data and monitor calibration drift.
- **Files:** `detection/risk_engine.py`, `models/prediction.py`, `scripts/calibrate_message_model.py`, `app.py`.
- **Regression tests:** Assert user-facing labels and explanation explicitly state that the value is not fraud probability.

## Medium

### M-01 — Knowledge-base sources have different runtime roles

- **Evidence:** `indian_scam_patterns.json` is loaded by `features.text_features.load_kb`; it embeds 594 imported rules. `imported_rules_v5_original.json` is not loaded by the runtime. `brand_domains.json` and `verified_domains.json` are loaded by `ThreatIndex.load`. `scam_taxonomy.json` has no scan-time consumer found.
- **Impact:** Contributors may incorrectly expect all five JSON files to be independent runtime engines or ML training labels.
- **Recommendation:** Keep `KNOWLEDGE_BASE_USAGE.md` authoritative; add automated tests that enumerate runtime loaders and compare source snapshot with embedded rules. Keep taxonomy as taxonomy unless explicit labelled examples are added.
- **Files:** `knowledge_base/*.json`, `features/text_features.py`, `database/repository.py`, `scripts/build_knowledge_base.py`.
- **Regression tests:** Exact 594-rule payload parity; taxonomy not used as model labels; no unreviewed domain promoted to official.

### M-02 — Brand model is synthetic-only and must remain auxiliary

- **Evidence:** `brand_model.metadata.json` explicitly says entirely synthetic `.example` lookalikes; `DomainDetector` only applies it as weak corroboration and only when plausible brand token context exists.
- **Impact:** Reported 1.0 metrics are likely specific to generated data and do not demonstrate real brand impersonation generalization.
- **Recommendation:** Preserve weak-signal semantics; never let this model alone issue SCAM. Collect reviewed, real-world and hard-negative brand-domain data before any promotion.
- **Files:** `models/training/train_all.py::train_brand_model`, `detection/domain_detector.py`, metadata.
- **Regression tests:** Exact official domain must override model suspicion; synthetic-only model cannot independently trigger SCAM.

### M-03 — Sender assessment is not sender authentication

- **Evidence:** `detection/message_detector.py::_sender_assessment` classifies sender strings by format and describes IDs/numbers as unverified; sender signal has zero scoring weight.
- **Impact:** SMS sender IDs can be spoofed; the detector cannot verify origin or carrier identity.
- **Recommendation:** Keep it informational. Rename any UI wording that could imply authentication. Do not use sender format as proof of identity.
- **Files:** `detection/message_detector.py`, `app.py`.
- **Regression tests:** Sender assessment never changes risk score; sender identity remains “unverified” absent a trusted verification source.

### M-04 — Threat-feed freshness and availability are external dependencies

- **Evidence:** Feed collection is separate from scan-time local lookup. OpenPhish is disabled by default and license-gated; URLhaus is disabled unless key and usage confirmation are provided. PhishTank requires feed collection. I4C research is public advisory metadata, not a complaint API.
- **Impact:** Offline intelligence may be absent or stale; no feed hit does not mean safe.
- **Recommendation:** Show last successful update, feed status, license state and record age. Preserve distinct verified phishing, malware and unverified suspicious categories.
- **Files:** `threat_intelligence/*.py`, `datasets/threat_intel_ingestion.py`, `scripts/update_intelligence.py`, `database/repository.py`.
- **Regression tests:** Feed outage does not clear old DB; automated feed cannot become verified; malware never relabelled as phishing; stale index is disclosed.

### M-05 — Taxonomy and imported rules should not be treated as supervised training data

- **Evidence:** Taxonomy has 20 category descriptions; imported rules contain pattern definitions, not per-example labels. The trainer reads CSV datasets and does not turn taxonomy/rule JSON into labelled message examples.
- **Impact:** Treating rules/categories as labelled examples would introduce weak labels and potentially circular evaluation.
- **Recommendation:** Maintain strict separation among detection rules, taxonomy references, synthetic examples, and independently labelled training/evaluation examples.
- **Files:** `knowledge_base/scam_taxonomy.json`, `knowledge_base/imported_rules_v5_original.json`, `models/training/train_all.py`.
- **Regression tests:** Training source registry only accepts approved labelled datasets; KB category/rule objects rejected as direct supervised examples.

### M-06 — Some capabilities are intentionally not part of the scan path

- **Evidence:** `dnspython` and `python-whois` appear in requirements, but no DNS/WHOIS calls are present in the runtime scan pipeline. Redirect/page inspection is explicitly excluded.
- **Impact:** Dependency presence may mislead documentation readers into believing DNS or WHOIS analysis is active.
- **Recommendation:** Document dependency purpose or remove unused dependencies in a separate reviewed maintenance change. Do not claim a feature from requirements alone.
- **Files:** `requirements.txt`, `detection/url_detector.py`, `features/url_features.py`.
- **Regression tests:** Static architecture test or dependency-usage audit prevents unsupported feature claims.

### M-07 — Imported rules are embedded in the runtime KB, not a second engine

- **Evidence:** Both JSON files contain 594 rules with 594 unique IDs; their order and serialized rule payloads are identical. `ScamPatternEngine` reads `imported_rules` from the main KB.
- **Impact:** Loading the original snapshot again as a second engine would double-count signals and increase maintenance risk.
- **Recommendation:** Keep one runtime source. Preserve the original snapshot as provenance and enforce exact parity in tests.
- **Files:** `knowledge_base/indian_scam_patterns.json`, `knowledge_base/imported_rules_v5_original.json`, `detection/scam_patterns.py`.
- **Regression tests:** Existing imported-rule count/parity test should assert IDs, order and payload equality.

## Low

### L-01 — UI is presentation, not an independent detector

- **Evidence:** `app.py::scan_input` validates text and calls the existing cached `RiskEngine` with prediction logging disabled. It does not implement a separate algorithm.
- **Impact:** UI-specific detector logic could drift if future code duplicates scan logic in the UI.
- **Recommendation:** Continue routing all scans through RiskEngine and keep UI tests focused on input handling and rendering.
- **Files:** `app.py`, `detection/risk_engine.py`, `tests/test_streamlit_app.py`.
- **Regression tests:** Existing tests verify engine reuse and disabled prediction logging.

### L-02 — Reports and metadata are historical evidence, not live state

- **Evidence:** `data/reports/*.json`, `reports/*.md`, and model metadata are committed snapshots. Some report text predates the current code and must not be treated as a runtime fact.
- **Impact:** Documentation can drift from the actual main branch.
- **Recommendation:** Stamp reports with commit SHA, generation time, input hashes and tool version; regenerate only from executed artifacts.
- **Files:** `scripts/generate_reports.py`, `data/reports/`, `reports/`, `models/saved/*.metadata.json`.
- **Regression tests:** Generated report must include current commit and artifact hashes.

## Positive findings worth preserving

- Message detection uses multi-group behaviour rather than a single “bank/OTP/urgent” keyword.
- Imported rule weights are capped and aggregated once per family to reduce template inflation.
- Embedded URL scanning is capped at 20 and reports omitted links.
- Sender authenticity remains separate from message-content risk.
- URL/brand logic compares hostname labels, not arbitrary brand words in the path.
- Unknown domains are not automatically treated as malicious.
- Verified phishing URL evidence is not automatically promoted to an entire registered domain.
- URL ML is suppressed for detected out-of-distribution bare homepage/popular-domain cases.
- Threat-intelligence categories keep verified phishing, malware, and automated unverified feeds distinct.
- Model loader validates model names and prevents path traversal.
- Training code records provenance hashes and uses grouped splits/validation guardrails.

## Prioritized next steps

1. **P0:** Make model artifact presence and reproducible training inputs explicit in startup/status documentation.
2. **P0:** Regenerate or quarantine stale model metadata; tie each artifact to exact code/data hashes.
3. **P1:** Complete independently sourced human-reviewed multilingual message validation and temporal URL validation.
4. **P1:** Re-run training and evaluation from a reproducible dataset manifest; report per-language and out-of-distribution metrics.
5. **P2:** Improve feed freshness/status reporting and maintain evidence-category separation.
6. **P2:** Decide whether DNS/WHOIS/certificate/redirect enrichment is intentionally out of scope or should be designed as a separately consented optional service.
7. **P3:** Remove or explain unused dependencies and continuously check documentation against runtime code.

## Validation performed for this audit

- Inspected the recursive tracked tree and core detector, feature, trainer, model-loader, database, threat-feed, KB and test files on the baseline commit.
- Compared the 594 embedded imported rules with the 594-rule source snapshot: exact payload parity, same order, all IDs unique, no duplicate signatures detected.
- Counted KB records: 20 patterns, 16 indicator definitions, 594 embedded rules; 29 brand-domain records (11 candidate_unreviewed); 18 verified-domain records; 20 taxonomy categories.
- Did **not** run pytest, retrain models, reproduce model metrics, or perform an interactive browser acceptance test as part of this documentation-only audit.
