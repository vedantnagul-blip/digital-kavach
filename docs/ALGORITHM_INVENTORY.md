# Digital Kavach — Algorithm Inventory

**Audit baseline:** branch `main`, commit `e208071bdea3fdccc126dbd025a5c61b8f1d3115` (24 December 2026).  
**Scope:** tracked repository tree contains 170 files, including 99 Python files. This inventory covers the complete tracked path list and gives deeper algorithm-level evidence for the runtime, feature, training, data, persistence, and test paths listed below.  
**Important:** This is a source-code audit, not a production certification or independent accuracy validation.

## How to read the status

| Used? | Status | Meaning |
|---|---|---|
| Yes | Active | Called on the normal runtime path, or implemented and used by the corresponding training/data pipeline. |
| Conditional | Conditional / Optional | Runs only when an artifact, database, configuration, or explicit command is available. |
| No | Not implemented | No implementation was found in the audited source path. |
| Yes | Partial / Experimental | A limited heuristic exists; it must not be described as a complete capability. |
| Yes | Test-only | Exists in regression/evaluation code, not as a production detector. |

A dependency, comment, metadata field, or README claim is not sufficient evidence. Evidence below names the implementation file and function/class.

## 1. Master algorithm inventory

| Algorithm / technique | Used? | Implementation status | Purpose / explanation | Evidence |
|---|---|---|---|---|
| Regular-expression matching | Yes | Active | Matches scam phrases, URL strings, OTP/UPI requests, and structural indicators. | `detection/imported_rule_engine.py::_matches`; `detection/message_detector.py`; `detection/url_detector.py` |
| Exact phrase / keyword matching | Yes | Active | Finds configured indicator phrases after text normalization. | `features/text_features.py::match_indicators` |
| Keyword proximity | Yes | Active | Requires two regex patterns to occur within a bounded character distance. | `detection/imported_rule_engine.py::_matches`, `keyword_proximity` branch |
| Multi-indicator pattern matching | Yes | Active | Requires minimum indicator counts, groups, required indicators and exclusions. | `features/text_features.py::pattern_hits` |
| Behavioural convergence | Yes | Active | Detects combined account context + anomaly/restriction + verification + consequence pressure. | `detection/imported_rule_engine.py::_bank_revalidation_convergence` |
| Multi-group signal correlation | Yes | Active | Adds bounded evidence when independent behavioural groups co-occur. | `detection/scam_patterns.py::ScamPatternEngine.analyse` |
| Negative-context / negation guard | Yes | Active | Avoids interpreting common OTP warnings as requests to disclose credentials. | `features/text_features.py::match_indicators` |
| Legitimate-context guard | Yes | Active | Applies bounded negative evidence for known genuine-service wording. | `features/text_features.py::legitimate_guards`; `detection/scam_patterns.py` |
| Weighted rule scoring | Yes | Active | Converts matched pattern families and signals into bounded risk contributions. | `detection/scam_patterns.py`; `detection/risk_engine.py::_dimensions` |
| Rule-family aggregation and cap | Yes | Active | Takes the maximum source weight per family and caps imported-rule contribution to 20. | `detection/scam_patterns.py::ScamPatternEngine.analyse` |
| Unicode NFKC normalization | Yes | Active | Canonicalizes compatibility characters and removes selected zero-width characters for imported rules. | `detection/imported_rule_engine.py::normalize_rule_text` |
| Message normalization | Yes | Active | NFKC and whitespace normalization while retaining meaningful punctuation/digits. | `datasets/preprocessing.py::normalize_message` |
| Regex URL extraction | Yes | Active | Extracts explicit URLs and bare domains from message text. | `detection/message_detector.py::extract_message_urls` |
| Markdown link extraction | Yes | Active | Extracts link destinations before scanning remaining message text. | `detection/message_detector.py::extract_message_urls` |
| Embedded URL analysis | Yes | Active | Sends up to 20 extracted links to the same URL detector and reports omitted links. | `detection/message_detector.py::MessageDetector._analyse` |
| URL parsing / normalization | Yes | Active | Canonicalizes URLs and extracts hosts, registered domains, and paths. | `datasets/preprocessing.py::normalize_url`, `host_of`, `registered_domain`; `detection/url_detector.py` |
| Public-suffix / registered-domain extraction | Yes | Active | Uses a bundled public-suffix snapshot through tldextract; scanning does not require a live suffix fetch. | `datasets/preprocessing.py::_EXTRACT`, `domain_parts` |
| IP-literal detection | Yes | Active | Identifies IPv4/IPv6 host literals and emits bounded risk evidence. | `datasets/preprocessing.py::is_ip_host`; URL/domain detectors |
| URL lexical feature extraction | Yes | Active | Extracts URL length, host/path/query shape, labels, character counts and token flags. | `features/url_features.py::extract_url_features` |
| Shannon character entropy | Yes | Active | Measures character-distribution entropy of URL and host strings. | `features/url_features.py::_entropy` |
| Suspicious extension / lure token heuristics | Yes | Active | Flags selected executable/archive extensions and credential/lure words. | `features/url_features.py`; `detection/domain_detector.py` |
| Homoglyph/confusable folding | Yes | Active | Maps selected Latin/Cyrillic/Greek confusables and common visual substitutions. | `features/domain_features.py::fold_homoglyphs` |
| Levenshtein edit distance | Yes | Active | Detects bounded brand typosquats on hostname labels. | `features/domain_features.py::levenshtein`, `analyse_brand` |
| Brand/deceptive-subdomain detection | Yes | Active | Compares hostname labels to curated brand domains and aliases; URL path brand names are not treated as host impersonation. | `features/domain_features.py::analyse_brand`; `detection/brand_impersonation.py` |
| Punycode/non-ASCII host detection | Yes | Active | Reports internationalized/punycode hostname evidence. | `features/domain_features.py::analyse_brand`; `detection/domain_detector.py` |
| Threat-feed exact matching | Conditional | Conditional | Looks up exact normalized URL and explicitly supplied domain indicators in the local SQLite-backed index. | `database/repository.py::ThreatIndex.load`, `lookup`; `detection/url_detector.py` |
| Tranco popularity lookup | Conditional | Conditional | Uses a locally available Tranco rank as weak bounded reputation evidence, never as proof of safety. | `database/repository.py::ThreatIndex.load`; `detection/domain_detector.py::DomainDetector._analyse` |
| UPI URI parsing | Yes | Active | Parses UPI payment-intent query parameters without opening a webpage. | `detection/url_detector.py::analyse_upi_uri`; `detection/risk_engine.py::scan_qr_payload` |
| Sender format assessment | Yes | Partial | Classifies sender strings as unknown, unverified sender ID, or personal number; it cannot authenticate the sender. | `detection/message_detector.py::_sender_assessment` |
| Language identification | No | Not implemented | No general language-identification model/library is called by the scan path. | No runtime language detector found |
| Multilingual phrase/rule coverage | Yes | Partial | English, Hindi and Marathi phrases exist in KB/rules; mixed-language detection is phrase/regex based, not language understanding. | `knowledge_base/indian_scam_patterns.json`; `imported_rules_v5_original.json`; message detector |
| TF-IDF word n-grams | Conditional | Conditional | Used by message-model training pipelines and a saved text model when a compatible `.joblib` exists. | `features/text_features.py::build_word_pipeline`, `build_svm_pipeline`; `models/training/train_all.py::train_message_models` |
| TF-IDF character n-grams | Conditional | Conditional | Used by message and brand model candidates; helps capture spelling variants and character patterns. | `features/text_features.py::build_char_pipeline`; `models/training/train_all.py::train_brand_model` |
| Logistic Regression | Conditional | Conditional | Candidate message/URL/brand classifier; not guaranteed to be the selected model for a particular training run. | `models/training/train_all.py::train_url_models`, `train_message_models`, `train_brand_model` |
| Linear SVM (LinearSVC) | Conditional | Conditional | Candidate message classifier using TF-IDF word n-grams; decision margins are converted to bounded scores in inference code. | `features/text_features.py::build_svm_pipeline`; `models/training/train_all.py::train_message_models` |
| Random Forest | Conditional | Conditional | Candidate classifier in URL and message training. | `models/training/train_all.py::train_url_models`, `train_message_models` |
| HistGradientBoosting | Conditional | Conditional | Candidate URL classifier; current committed URL metadata identifies this as the previously selected model. | `models/training/train_all.py::train_url_models`; `models/saved/url_model.metadata.json` |
| LightGBM | Conditional | Optional | URL training candidate only when optional package imports successfully. | `models/training/train_all.py::train_url_models` |
| Feature scaling | Conditional | Conditional | StandardScaler is part of the URL Logistic Regression candidate pipeline. | `models/training/train_all.py::train_url_models` |
| Model probability / decision-score inference | Conditional | Conditional | Uses positive class label 1 explicitly; handles predict_proba and decision_function. | `models/prediction.py::predict_proba`, `predict_proba_features` |
| Platt-style score calibration | Conditional | Optional | Applies a sigmoid mapping from a model-hash-bound calibration JSON; the calibration workflow is message-focused. | `models/prediction.py::load_score_calibrator`, `_apply_score_calibrator`; `scripts/calibrate_message_model.py` |
| Domain-grouped URL splitting | Yes | Active in training | Keeps registered domains disjoint between train, validation and test. | `models/training/train_all.py::_grouped_url_splits` |
| Stratified grouped message splitting | Yes | Active in training | Uses grouped stratification to reduce template/source leakage across partitions. | `models/training/train_all.py::_grouped_message_splits` |
| Grouped cross-validation | Yes | Active in training | Uses StratifiedGroupKFold for message partitions. | `models/training/train_all.py::_grouped_message_splits` |
| Candidate model selection / guardrails | Yes | Active in training | Selects on validation metrics and false-positive/control rates before one-time test evaluation. | `models/training/train_all.py::_select_url_candidate`, `_select_message_candidate` |
| Dataset deduplication | Yes | Active in cleaning/training | Removes duplicate rows and handles conflicting-label groups. | `datasets/deduplication.py::dedupe_urls`, `dedupe_messages` |
| Dataset label mapping | Yes | Active in cleaning | Maps external labels to internal binary semantics and rejects unknown labels. | `scripts/clean_data.py::_binary_label`, `_phiusiil_internal_label` |
| Dataset/provenance hashing | Yes | Active in training | Records SHA-256, dataset manifests, versions, source terms and model hash. | `models/training/train_all.py::_training_provenance` |
| Evaluation metrics | Yes | Active in evaluation | Computes accuracy, precision, recall, F1, confusion matrix and optional average precision. | `models/evaluation/metrics.py::compute_metrics` |
| Temporal URL benchmark audit | Yes | Test/audit path | Validates timestamp, provenance, URL/domain separation and snapshot hashes; it does not itself train a model. | `scripts/audit_url_temporal_validation.py` |
| Message validation audit | Yes | Test/audit path | Checks provenance, labels, language coverage and duplicates without printing message text. | `scripts/audit_message_validation.py` |
| Risk signal aggregation | Yes | Active | Separates message, domain, sender, and threat-intelligence evidence classes. | `detection/risk_engine.py::_dimensions`, `_combine` |
| Threshold-based verdict | Yes | Active | Maps bounded risk score to SAFE, SUSPICIOUS or SCAM using fixed thresholds. | `detection/risk_engine.py::SAFE_MAX`, `SCAM_MIN`, `_combine` |
| Confidence indicator | Yes | Active | Derives a heuristic confidence indicator from evidence counts/classes; not a calibrated fraud probability. | `detection/risk_engine.py::_combine` |
| Evidence/explanation generation | Yes | Active | Returns matched signals, evidence sources and recommended action. | `detection/risk_engine.py::_explain`, `RiskResult.as_dict` |
| Database persistence | Conditional | Conditional | Stores threat data, metadata and optional prediction logs in SQLite. | `database/repository.py::Repository`; `detection/risk_engine.py` |
| Neural network / deep learning | No | Not implemented | No neural-network architecture or training path found. | No implementation found |
| Transformer / LLM inference | No | Not implemented | No transformer inference or hosted AI call is used by the local scan path. | No implementation found |
| Naive Bayes | No | Not implemented | No Naive Bayes estimator found in training pipeline. | No implementation found |
| XGBoost | No | Not implemented | No XGBoost estimator found in training pipeline. | No implementation found |
| DNS resolution / DNS reputation | No | Not implemented in scan path | No DNS query is performed during URL/domain scanning. | `detection/url_detector.py` module contract; no DNS call in scan path |
| WHOIS / domain-age lookup | No | Not implemented in scan path | No WHOIS query or domain-age feature is computed during scanning. | No scan-path call found |
| TLS certificate analysis | No | Not implemented | No certificate retrieval or validation logic in scan path. | No implementation found |
| Redirect following / destination expansion | No | Not implemented | Submitted links are not opened and redirects are not followed. | `detection/url_detector.py` module contract; README |
| Page HTML/content analysis | No | Not implemented | No target page is fetched or inspected during local scan. | `detection/url_detector.py` module contract |
| Real-time network threat lookup during scan | No | Not implemented | Threat feeds are collected separately; scan-time matching uses the local index. | `detection/url_detector.py`; `scripts/update_intelligence.py` |

## 2. Per-file inventory — runtime and feature code

| File | Responsibility | Algorithms / techniques | Runtime status | Dependencies / callers | Tests |
|---|---|---|---|---|---|
| `main.py` | CLI entry point | argparse routing, JSON serialization, batch CSV iteration | Active | Calls RiskEngine and scripts | CLI help covered by `tests/test_streamlit_app.py`; scan paths covered by engine tests |
| `app.py` | Local Streamlit UI | Input validation, cached engine reuse, result rendering; no detector algorithm of its own | Active | Calls RiskEngine through `scan_input` | `tests/test_streamlit_app.py` |
| `config/settings.py` | Paths and environment configuration | Environment loading, dataclass settings | Active | Imported by most packages | Indirectly covered throughout |
| `config/logging_config.py` | Shared logging | Standard Python logging configuration | Active | Application and scripts | Indirect |
| `config/__init__.py` | Configuration exports | No detection algorithm | Active support code | Imports settings | Indirect |
| `detection/__init__.py` | Shared result types | Dataclasses for Signal, DetectionResult and RiskResult | Active support code | All detectors and engine | Risk-engine tests |
| `detection/message_detector.py` | Message scan | Regex URL extraction, Markdown extraction, KB patterns, indicators, negation guards, optional text ML, embedded URL scans, sender format assessment, deterministic behavioural rules | Active; ML conditional | Called by RiskEngine; uses ScamPatternEngine and URLDetector | `test_messages.py`, URL extraction/limit tests, user-case tests |
| `detection/scam_patterns.py` | Message rule orchestration | Pattern matching, imported-rule adapter, group aggregation, bounded scoring, legitimate-context credit | Active | Called by MessageDetector; uses text_features and imported_rule_engine | `test_messages.py`, `test_imported_rules.py` |
| `detection/imported_rule_engine.py` | Imported rule execution | Regex, keyword proximity, URL-domain, UPI and structure rule types; NFKC/casefold normalization; bounded regex compilation | Active | Called by ScamPatternEngine | `test_imported_rules.py` |
| `detection/url_detector.py` | URL and UPI scan | URL normalization, local threat lookup, domain detector, structural heuristics, optional tabular ML with applicability suppression | Active; ML/feed data conditional | Called by RiskEngine and MessageDetector | `test_urls.py`, `test_phase1_reconciliation.py`, `test_phase4_detection_integration.py` |
| `detection/domain_detector.py` | Domain reputation | Tranco rank, curated domain membership, brand detector, lure vocabulary, fake-government suffix rule, optional synthetic brand model | Active; data/model conditional | Called by URLDetector | `test_domains.py`, `test_urls.py` |
| `detection/brand_impersonation.py` | Brand identity heuristics | Curated aliases, homoglyph/typosquat/deceptive-subdomain rules | Active | Called by DomainDetector; reads brand-domain records | `test_domains.py` |
| `detection/risk_engine.py` | Unified scan and verdict | Signal aggregation, weighted combination, evidence floors/caps, thresholds, heuristic confidence, explanation | Active | Called by CLI/UI; creates detectors and optional repository logger | `test_risk_engine.py`, `test_verdict_consistency.py`, integration tests |
| `features/text_features.py` | Text features and KB matching | Phrase indicators, clause-aware negation, legitimate guards, structured multi-group patterns, TF-IDF pipeline builders | Rule features active; vectorizers used by training | Called by ScamPatternEngine and training pipeline | Message and model tests |
| `features/url_features.py` | URL ML features | Offline lexical features, entropy, URL shape, feature allowlist/exclusions | Active | Called by URLDetector and trainer | URL/model tests |
| `features/domain_features.py` | Domain string similarity | Confusable folding, Levenshtein, hostname-label matching | Active | Called by brand detector and domain detector | `test_domains.py` |
| `datasets/preprocessing.py` | Normalization and domain parsing | NFKC, whitespace normalization, URL parsing, bundled PSL extraction, IP detection, dedup keys | Active | Detectors, features, data pipeline | Domain/URL/dataset tests |
| `database/repository.py` | SQLite data access and offline index | SQLAlchemy persistence, direct SQLite index loading, exact URL/domain lookup | Conditional data integration | RiskEngine constructs ThreatIndex; update scripts populate | `test_threat_index.py`, risk-engine and feed tests |
| `database/connection.py` | SQLite session lifecycle | SQLAlchemy engine/session and schema initialization | Conditional on DB operations | Repository and health checks | Database/risk tests |
| `database/models.py` | Persistence schema | ORM table definitions and provenance fields; no detection algorithm | Active support code | Repository | Schema tests |
| `models/prediction.py` | Offline model inference | Safe model-name/path validation, joblib loading, class-label orientation, sigmoid of decision margins, optional hash-bound score calibration | Conditional | MessageDetector, URLDetector, DomainDetector | Prediction/model/calibration tests |
| `models/release_manager.py` | Model release safety | SHA-256 manifests, archive and verified restore | Operational utility | Archive/rollback scripts | `test_phase7_model_rollback.py` |
| `models/evaluation/metrics.py` | Evaluation metrics | Binary metric calculation and confusion-matrix plot | Active when evaluation invoked | Trainer/evaluation script | `test_metrics.py`, metric validation tests |
| `models/training/train_all.py` | Model training | URL tabular candidates; message TF-IDF candidates; brand character TF-IDF + LR; grouped splits; validation guardrails; provenance | Explicit training command only | Called by `scripts/train_models.py` | `test_training_splits.py`, model/provenance tests |
| `scripts/train_models.py` | Training CLI wrapper | Selects URL/message/brand/all training functions | Explicit command | Calls train_all | Training tests |
| `scripts/evaluate_models.py` | Evaluation orchestration | Loads artifacts, computes metrics, confusion matrices, curated end-to-end cases | Explicit command | Calls model and RiskEngine APIs | Evaluation suite tests |
| `scripts/calibrate_message_model.py` | Message score calibration | Logistic sigmoid/Platt-style fit, Brier score, ECE, threshold metrics, approval gate | Explicit opt-in workflow | Uses model inference and validation CSV | `test_phase7_calibration.py` |
| `scripts/build_knowledge_base.py` | Knowledge-base generator | Deterministic construction of taxonomy, patterns, brand references and synthetic message rows | Explicit build command | Produces KB and synthetic CSV files | KB schema and rule tests |
| `scripts/update_intelligence.py` | Local intelligence updater | Schema/provenance validation, staging database build, atomic swap | Explicit update command; scan is offline | Uses datasets, feed snapshots and SQLite | `test_update_intelligence.py`, risk tests |
| `scripts/collect_data.py` | Data collection orchestration | Authorized downloads and feed collection | Network required; not scan-time | Feed collectors and downloaders | Feed/collection tests |
| `scripts/clean_data.py` | Dataset preparation | Label mapping, normalization, deduplication, holdout overlap removal, Tranco control splitting | Explicit preprocessing | Dataset modules and data files | `test_data_cleaning.py` |
| `scripts/audit_datasets.py` | Dataset quality audit | Label/language/duplicate/holdout-overlap statistics | Explicit audit | Dataset files and registry | `test_dataset_audit.py` |
| `scripts/audit_message_validation.py` | Independent message corpus gate | Provenance, label, language and duplicate validation | Explicit audit | Human-reviewed validation CSV | Monitor/validation tests |
| `scripts/audit_url_temporal_validation.py` | Temporal URL benchmark gate | Time parsing, canonical URL hashing, URL/domain split leakage checks | Explicit audit | Independent temporal benchmark CSV | `test_phase8_temporal_url_audit.py` |
| `scripts/generate_reports.py` | Report generation | Aggregates reports/metadata and database counts; not a detector | Explicit command | Reports, KB, DB and model metadata | Report generation indirectly exercised |
| `scripts/healthcheck.py` | Operational health | SQLite integrity and model metadata/artifact presence checks | Explicit command | Database and saved model directory | `test_phase7_healthcheck.py` |
| `scripts/local_monitor.py` | Local monitoring | Aggregate DB queries, periodic checks, optional SMTP alerts, loopback HTTP server | Explicit command | SQLite and SMTP config | `test_phase7_monitor_validation.py` |
| `scripts/backup_database.py` | Database backup | SQLite backup API and integrity verification | Explicit command | SQLite database | Security/backup tests |
| `scripts/restore_database.py` | Database restore | Read-only integrity check and atomic verified replacement | Explicit command | SQLite backup | Security/backup tests |
| `scripts/prune_prediction_logs.py` | Data retention | Time-window SQL deletion with preview/apply behaviour | Explicit command | PredictionLog table | `test_phase7_retention.py` |
| `scripts/archive_model_release.py` | Model archive CLI | SHA-256 release archive | Explicit command | Model release manager | Rollback tests |
| `scripts/rollback_model_release.py` | Model rollback CLI | Hash-verified restore | Explicit command | Model release manager | Rollback tests |
| `scripts/phase7_windows_acceptance.ps1` | Windows acceptance orchestration | Operational smoke/acceptance checks; no scam algorithm | Manual/CI Windows gate | Python CLI, DB, model metadata, optional email | PowerShell syntax checked in Windows CI |

## 3. Per-file inventory — data and threat intelligence modules

| File | Responsibility | Technique | Status | Notes |
|---|---|---|---|---|
| `datasets/deduplication.py` | URL/message duplicate removal | Canonical dedup keys, conflicting-label group detection | Active in cleaning/training | Does not decide scam labels. |
| `datasets/downloaders.py` | Safe source download | Timeouts, retries, byte limits, SHA-256, timestamps | Conditional on collection/update | Not called during local scan. |
| `datasets/registry.py` | Source metadata registry | Declarative source/license/provenance records | Active support code | Metadata only; it does not download datasets. |
| `datasets/preprocessing.py` | Shared normalization | Text/URL/domain normalization, PSL parsing, IP checks | Active | Also used in runtime detectors. |
| `datasets/validators.py` | Source file validation | CSV/TSV/text/JSON schema and label checks | Active in data pipeline | Not runtime scam detection. |
| `datasets/threat_intel_ingestion.py` | Feed adapter | Publisher status mapping, evidence category separation | Active on ingestion path | Prevents automated OpenPhish evidence from being upgraded to verified. |
| `datasets/threat_intel_quality.py` | Threat record quality | URL/domain scope validation, timestamp checks, normalization, deduplication and replacement guard | Active on ingestion/update path | Absence from a feed is not treated as safety. |
| `threat_intelligence/__init__.py` | Feed result schema | Structured collector result/status model | Active support code | No detection logic. |
| `threat_intelligence/phishtank.py` | PhishTank collector | Community-verified phishing feed import | Conditional network collection | Stored records can later be used by local index. |
| `threat_intelligence/openphish.py` | OpenPhish collector | Automated suspicious feed import | Conditional and license-gated | Kept as unverified evidence. |
| `threat_intelligence/urlhaus.py` | URLhaus collector | Malware feed adapter | Disabled unless configured/authenticated | Malware category remains distinct from phishing. |
| `threat_intelligence/tranco.py` | Tranco baseline | Domain popularity rank import | Conditional network/data update | Popularity is not a safe label. |
| `threat_intelligence/i4c_research.py` | Public advisory research | HTTP fetch + BeautifulSoup extraction of public advisory metadata | Conditional network research | Not a complaint API; advisory narratives are not automatically labelled training rows. |

## 4. Knowledge-base consumption summary

| File | Records | Runtime consumer | Actual effect |
|---|---:|---|---|
| `indian_scam_patterns.json` | 20 patterns; 16 indicator definitions; 594 embedded imported rules | `features.text_features.load_kb`; `ScamPatternEngine` | Main message KB; indicators/patterns and embedded imported rules contribute message signals. |
| `imported_rules_v5_original.json` | 594 rules; 10 families | No runtime loader found | Original source snapshot only. It is not a second rule engine. |
| `brand_domains.json` | 29 unique domain records; 11 marked candidate_unreviewed | `ThreatIndex.load` and `BrandImpersonationDetector` | Supplies official-domain and alias references; reviewed status is considered by matching logic. |
| `verified_domains.json` | 18 unique curated records | `ThreatIndex.load` | Supplies positive official-domain references and bounded reputation credit; not an exhaustive allowlist. |
| `scam_taxonomy.json` | 20 categories | Build/report/documentation paths; no scan-time runtime consumer found | Classification vocabulary/reference only; not labelled training examples by itself. |

The embedded 594 rules and the 594-rule original snapshot were compared during this audit: IDs are unique in both, order is identical, and serialized rule payloads match exactly. There are no duplicate rule IDs or duplicate rule signatures in those two snapshots.

## 5. Model inventory — current tracked repository state

| Model | Training implementation | Runtime consumer | Committed binary? | Current evidence |
|---|---|---|---|---|
| `message_model` | TF-IDF word LR, char LR, word LinearSVC, word RF candidates | `MessageDetector` → `predict_proba` | No `.joblib` in tracked tree | Metadata describes a historical TF-IDF word LinearSVC run; metadata warns most Indian-language examples are synthetic. |
| `url_model` | URL feature matrix + LR, RF, HistGradientBoosting, optional LightGBM candidates | `URLDetector` → `predict_proba_features` | No `.joblib` in tracked tree | Metadata describes a historical HistGradientBoosting run on URL-string features; output is a signal, not proof. |
| `brand_model` | Character TF-IDF + LogisticRegression on synthetic lookalikes | `DomainDetector` → `predict_proba` | No `.joblib` in tracked tree | Metadata explicitly says training was entirely synthetic `.example` lookalikes and model is auxiliary weak evidence. |

**Runtime consequence:** `models/prediction.py::available_models` enumerates `.joblib` files. Metadata JSON alone does not load a model. On a clean checkout of this audited commit, ML inference is conditional and should be treated as unavailable until the model artifacts are trained/generated locally. A developer's untracked local artifacts may make their local runtime differ from the tracked repository.

## 6. Files that are not algorithms

- `data/reports/*.json`, `reports/*.md`, `docs/*.md`: evidence, reports, policy and project documentation. They do not implement scan algorithms.
- `models/saved/*.metadata.json`: metadata/reporting only; they are not executable model binaries.
- `data/raw/.gitkeep`, `data/processed/.gitkeep`, `data/external/.gitkeep`, `data/reports/.gitkeep`, `data/synthetic/.gitkeep`, `models/saved/.gitkeep`, `reports/.gitkeep`: directory placeholders.
- CSV files under `data/synthetic/`: labelled synthetic examples / holdout material, not algorithms.
- `requirements.txt`: dependency declaration only. Installing dnspython or python-whois does not mean scan-time DNS or WHOIS analysis exists.
- GitHub workflow YAML files: CI, package and training orchestration, not runtime detectors.

## 7. Test coverage map

| Test file | Main covered behaviour |
|---|---|
| `tests/test_messages.py` | Safe/scam messages, multi-group rules, negation, sender separation, multilingual/code-switched cases, embedded links |
| `tests/test_imported_rules.py` | Regex, proximity, URL-domain, UPI, structure rules, convergence and aggregation cap |
| `tests/test_message_url_extraction.py`, `test_message_url_limit.py` | Markdown/plain URL extraction, punctuation and 20-link cap |
| `tests/test_urls.py`, `test_domains.py` | URL/domain/brand heuristics, official references, homoglyphs, false-positive guards, offline scan |
| `tests/test_threat_index.py` | URL-vs-domain evidence scope |
| `tests/test_risk_engine.py`, `test_verdict_consistency.py` | Verdicts, dimensions, confidence semantics, score floors and actions |
| `tests/test_prediction.py`, `test_prediction_class_semantics.py` | Decision margins and positive-class mapping |
| `tests/test_models.py`, `test_training_splits.py`, `test_training_provenance.py`, `test_training_score_mapping.py` | Model artifacts in test fixtures, split leakage, provenance and score semantics |
| `tests/test_phase7_calibration.py` | Calibration, model hash binding and approval |
| `tests/test_evaluation_suite.py`, `tests/test_metrics.py`, `tests/test_evaluation_metrics_validation.py` | End-to-end curated cases and metric validation |
| `tests/test_data_cleaning.py`, `test_dataset_audit.py`, `test_phiusiil_label_mapping.py` | Cleaning, labels, duplicates and dataset audit |
| `tests/test_phase5_threat_intel_ingestion.py`, `test_phase5_threat_intel_quality.py`, `test_update_intelligence.py` | Feed category mapping, evidence quality and update ingestion |
| `tests/test_phase7_healthcheck.py`, `test_phase7_model_rollback.py`, `test_phase7_monitor_validation.py`, `test_phase7_retention.py`, `test_phase7_security_backup.py` | Operational hardening, privacy, retention, backup and restore |
| `tests/test_phase8_temporal_url_audit.py` | Temporal benchmark leakage/provenance checks |
| `tests/test_phase1_reconciliation.py`, `test_phase4_detection_integration.py`, `test_user_reported_cases.py` | Cross-module regression/integration behaviour |
| `tests/test_streamlit_app.py` | UI startup, scan helper, no prediction logging, CLI help |
| `tests/eval_cases.py` | Synthetic curated evaluation fixtures; not an independent real-world dataset |

## 8. Whole-repository Python file index

The audited tree contains 99 tracked Python files. This index records every Python path, including support and test files. Empty package `__init__.py` files are package markers, not standalone algorithms.

**Application/configuration**
- `app.py`
- `main.py`
- `config/__init__.py`
- `config/logging_config.py`
- `config/settings.py`

**Detection**
- `detection/__init__.py`
- `detection/brand_impersonation.py`
- `detection/domain_detector.py`
- `detection/imported_rule_engine.py`
- `detection/message_detector.py`
- `detection/risk_engine.py`
- `detection/scam_patterns.py`
- `detection/url_detector.py`

**Features**
- `features/__init__.py`
- `features/domain_features.py`
- `features/text_features.py`
- `features/url_features.py`

**Datasets and database**
- `datasets/__init__.py`
- `datasets/deduplication.py`
- `datasets/downloaders.py`
- `datasets/preprocessing.py`
- `datasets/registry.py`
- `datasets/threat_intel_ingestion.py`
- `datasets/threat_intel_quality.py`
- `datasets/validators.py`
- `database/__init__.py`
- `database/connection.py`
- `database/models.py`
- `database/repository.py`

**Models**
- `models/__init__.py`
- `models/prediction.py`
- `models/release_manager.py`
- `models/evaluation/__init__.py`
- `models/evaluation/metrics.py`
- `models/training/__init__.py`
- `models/training/train_all.py`

**Threat intelligence**
- `threat_intelligence/__init__.py`
- `threat_intelligence/i4c_research.py`
- `threat_intelligence/openphish.py`
- `threat_intelligence/phishtank.py`
- `threat_intelligence/tranco.py`
- `threat_intelligence/urlhaus.py`

**Scripts**
- `scripts/__init__.py`
- `scripts/archive_model_release.py`
- `scripts/audit_datasets.py`
- `scripts/audit_message_validation.py`
- `scripts/audit_url_temporal_validation.py`
- `scripts/backup_database.py`
- `scripts/build_knowledge_base.py`
- `scripts/calibrate_message_model.py`
- `scripts/clean_data.py`
- `scripts/collect_data.py`
- `scripts/evaluate_models.py`
- `scripts/generate_reports.py`
- `scripts/healthcheck.py`
- `scripts/local_monitor.py`
- `scripts/prune_prediction_logs.py`
- `scripts/restore_database.py`
- `scripts/rollback_model_release.py`
- `scripts/train_models.py`
- `scripts/update_intelligence.py`

**Tests**
- `tests/__init__.py`
- `tests/eval_cases.py`
- `tests/test_data_cleaning.py`
- `tests/test_dataset_audit.py`
- `tests/test_domains.py`
- `tests/test_evaluation_metrics_validation.py`
- `tests/test_evaluation_suite.py`
- `tests/test_external_label_mapping.py`
- `tests/test_imported_rules.py`
- `tests/test_message_url_extraction.py`
- `tests/test_message_url_limit.py`
- `tests/test_messages.py`
- `tests/test_metrics.py`
- `tests/test_models.py`
- `tests/test_phase1_reconciliation.py`
- `tests/test_phase4_detection_integration.py`
- `tests/test_phase5_threat_intel_ingestion.py`
- `tests/test_phase5_threat_intel_quality.py`
- `tests/test_phase7_calibration.py`
- `tests/test_phase7_healthcheck.py`
- `tests/test_phase7_model_rollback.py`
- `tests/test_phase7_monitor_validation.py`
- `tests/test_phase7_retention.py`
- `tests/test_phase7_security_backup.py`
- `tests/test_phase8_temporal_url_audit.py`
- `tests/test_phiusiil_label_mapping.py`
- `tests/test_prediction.py`
- `tests/test_prediction_class_semantics.py`
- `tests/test_risk_engine.py`
- `tests/test_streamlit_app.py`
- `tests/test_threat_index.py`
- `tests/test_training_provenance.py`
- `tests/test_training_score_mapping.py`
- `tests/test_training_splits.py`
- `tests/test_update_intelligence.py`
- `tests/test_urls.py`
- `tests/test_user_reported_cases.py`
- `tests/test_verdict_consistency.py`

## 9. Audit boundaries

- This audit inspected the tracked source paths and key runtime/training/knowledge-base/test implementations at the baseline commit above.
- No model was retrained during the audit.
- No local browser acceptance test was run.
- No CI workflow was triggered by this documentation change.
- Existing report/metadata metrics were not independently reproduced here.
- Independent human-reviewed, representative English/Hindi/Marathi/Hinglish and temporally separated URL validation remains a separate requirement.
