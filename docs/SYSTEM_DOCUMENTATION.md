# Digital Kavach — System Documentation

## 1. Honest project status

Digital Kavach is an active Python codebase, not yet a certified production fraud-prevention service. Its implementation contains message, URL, domain, UPI-intent and risk aggregation modules, a local SQLite persistence layer, curated knowledge-base JSON, data ingestion/training scripts, and tests.

The checked-in test output file records **73 passed**; that is a historical report. The latest Phase 3 GitHub Actions run on this branch passed all four matrix jobs (Windows/Ubuntu × Python 3.11/3.12), each with **150 passed, 10 skipped and 0 failed**. The skipped tests require local model/data/database artifacts that are not provisioned in a clean checkout. See [the verified CI run](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51111613770).

The repository contains metadata for locally trained models. The metadata reports:
- URL model: trained on historical URL data, with a domain-grouped test split.
- Message model: metadata reports 5,159 real English SMS rows and 152 synthetic Indian examples; its separate holdout is small (14 rows) and includes false positives.
- Brand model: synthetic lookalike data.

These figures and metrics describe recorded training/evaluation runs only. They do **not** establish real-world performance on current Indian scam traffic. Indian-language coverage is particularly limited by synthetic examples. Synthetic data must be labelled as synthetic and must not be treated as real incident evidence.

Model files are not necessarily present in a fresh clone because `models/saved/*.joblib` is git-ignored. A missing model is expected to fall back to the explainable detection pipeline.

## 2. Architecture

| Area | Responsibility |
|---|---|
| `main.py` | CLI entry point: scan, batch, status and data/model workflows |
| `detection/message_detector.py` | Message patterns, indicators, embedded URLs and sender context |
| `detection/url_detector.py` | URL structure, threat-feed matching, domain analysis and optional URL model |
| `detection/domain_detector.py` | Registered-domain reputation and brand impersonation |
| `detection/brand_impersonation.py` | Brand/domain similarity evidence |
| `detection/scam_patterns.py` | Curated behavioural scam-pattern matching |
| `detection/risk_engine.py` | Evidence aggregation, verdict, explanation and user action |
| `features/` | Text, URL and domain feature extraction |
| `knowledge_base/` | Curated Indian scam patterns, brand domains and official-domain references |
| `datasets/` | Dataset registry, download, validation, deduplication and preprocessing |
| `models/` | Training, inference and evaluation helpers |
| `database/` | SQLAlchemy models, SQLite connection and repository |
| `threat_intelligence/` | Feed update and local threat-index support |
| `scripts/` | Collection, cleaning, training, evaluation, update and report workflows |
| `tests/` | Unit and end-to-end regression tests |

## 3. Detection flow

1. Input is normalised and classified as a message, URL, UPI payload or automatic input.
2. Message inputs are checked against behavioural patterns and text indicators.
3. Embedded URLs are extracted and passed to URL analysis.
4. URL analysis checks local threat intelligence, domain reputation, brand impersonation and structural features.
5. Optional local models contribute bounded evidence when available and applicable.
6. The risk engine combines evidence and emits SCAM, SUSPICIOUS or SAFE with matched indicators, confidence and a recommended action.
7. Prediction logging is local and can be disabled for a scan.

Sender authenticity is deliberately separate from message-content risk. An unknown sender is not, by itself, proof of a scam.

## 4. Offline and network safety

Local scanning is intended to be offline. The URL detector analyses strings and local indexes; it must not fetch submitted pages, follow redirects or resolve DNS as part of a scan. Dataset collection and threat-intelligence updates are separate workflows that may use the network.

A UPI URI represents a payment intent, not a webpage. Its presence alone is not proof of fraud. Users must independently confirm the payee and amount in their UPI app before authorising a payment.

## 5. Verdict interpretation

- **SCAM:** Strong or corroborated malicious evidence was found. Do not click, pay, install software or share credentials.
- **SUSPICIOUS:** Some risk evidence exists, but it is not conclusive. Verify independently through an official channel.
- **SAFE:** No meaningful indicators were found by the current local checks. This is not a guarantee of legitimacy.

The numeric score is an explainable heuristic, not a calibrated probability of fraud. The confidence field is an evidence-strength estimate, not a statistically calibrated confidence interval.

## 6. Data governance

Before adding any external source:
- Record its canonical URL, retrieval date, licence/terms, label semantics and transformations.
- Keep raw source data separate from cleaned and derived data.
- Preserve provenance and hashes for reproducibility.
- Respect commercial-use and redistribution restrictions.
- Do not scrape platforms in violation of their terms.
- Do not commit private user messages, credentials, downloaded raw datasets or sensitive reports.
- Label generated examples as synthetic at row level.

A dataset's availability does not automatically grant permission to redistribute it or trained artifacts derived from it.

## 7. Current limitations and production gaps

1. **Representative Indian-language data:** Build a legally usable, independently labelled corpus with realistic English, Hindi, Marathi and code-mixed examples. Include legitimate banking, OTP, payment and government messages as hard negatives.
2. **Evaluation discipline:** Maintain a frozen, deduplicated, time-aware and domain-grouped holdout. Report precision, recall, FPR, FNR, per-language metrics, calibration and confidence intervals. Avoid training/test leakage.
3. **Model provenance:** Training metadata now records input-dataset SHA-256 hashes, model-artifact SHA-256, random seed and runtime library versions. Licence and preprocessing-version fields still need to be embedded in every artifact manifest before the provenance gate is fully closed.
4. **Safe model loading:** Treat serialized model files as executable trusted artifacts. Never load a model downloaded from an untrusted source.
5. **URL parsing edge cases:** Add adversarial tests for Unicode/IDN, IPv4/IPv6, user-info, unusual ports, malformed encodings, trailing dots, shorteners and nested redirects. Do not visit the destination during scanning.
6. **Threat-intelligence freshness:** Record feed age and source confidence. Distinguish verified phishing, malware, and unverified community-feed matches.
7. **Operational resilience:** Add structured error handling, database migration strategy, backup/restore tests, bounded resource use and cross-platform CI.
8. **Privacy:** Define retention, redaction and opt-in logging. Prediction logs should not retain raw message content by default.
9. **API/service layer:** If a web API is introduced, add authentication, request-size limits, rate limiting, audit logging and deployment hardening.
10. **Security review:** Run dependency and static analysis, test malicious input handling and document the threat model.

## 8. Recommended release gates

A release should not be called production-ready until:
- Tests pass on supported Python versions and Windows/Linux.
- No scan path performs network I/O.
- Critical URL/message regression cases pass.
- Dataset and model provenance are complete.
- Per-language and hard-negative evaluation is independently reproducible.
- False-positive and false-negative rates meet documented thresholds on a representative untouched test set.
- Privacy, retention, backup and incident-response policies are documented.
- A security review has no unresolved critical/high findings.

## 9. Regression evaluation protocol

The portable CI job runs the deterministic message, URL, domain and end-to-end regression suites on Windows and Ubuntu. The end-to-end suite uses `tests/eval_cases.py` plus additional Hinglish and benign hard-negative cases, then computes confusion-matrix metrics from actual risk-engine outputs.

These curated examples are a software regression corpus, not a representative population sample. Their precision/recall/FPR/FNR must not be presented as real-world model accuracy. A production-quality performance claim requires a separately collected, legally usable, independently labelled, deduplicated and untouched holdout with adequate support per language and attack family.

The model-artifact tests in `tests/test_models.py` and database/data integration tests in `tests/test_risk_engine.py` require locally trained model files and/or populated local data. They remain separate from clean-checkout portable CI until CI fixtures or reproducible artifact provisioning are added.

## 10. Local commands

```bash
python main.py status
python main.py scan --type message --value "Paste a message here"
python main.py scan --type url --value "https://example.com"
python main.py batch --input data/synthetic/indian_holdout_eval.csv --column text --type message
pytest -q
```

The CLI's supported command names and flags are defined in `main.py`. Check the parser before relying on examples from older documentation.

## Phase 3 training and evaluation controls

- Message-model partitions group synthetic examples by source and `template_id` when available, keeping wording variants from the same template family together even across language variants. Older rows without template IDs use normalized-text grouping; real UCI SMS rows are isolated by normalized message text. A group must not cross train, validation, or test partitions.
- Synthetic data cleaning accepts `label`, `label_class` or `label_bin` with explicit scam/legitimate or binary labels. Unknown label values fail validation instead of silently becoming legitimate; template IDs are preserved into the processed message dataset.
- Synthetic holdout rows that share a training `template_id` or exact normalized message are removed before evaluation. If no independent holdout rows remain, holdout metrics are omitted rather than calculated on leaked data.
- Candidate model selection uses the validation partition only. Message-model selection first applies a 5% validation false-positive-rate guardrail, then prefers F1; if no candidate meets the guardrail, it selects the strongest validation F1 and records the measured trade-off. The test partition and separate synthetic holdout are evaluation-only and do not select the model.
- URL feature caches are bound to the ordered URL-input digest and feature-name schema. A stale, unreadable or mismatched cache is rebuilt rather than silently paired with newer labels.
- A verified phishing or malware URL feed record is matched to that exact URL. It is not automatically promoted to a malicious registered-domain verdict, because a legitimate domain can host an isolated malicious path or compromised page. Domain-level verdicts require an explicit domain indicator.
- Brand-lookalike training groups generated variants by official brand family, checks that both classes appear in train and test, and keeps variants of one brand in the same partition.
- Model metadata records SHA-256 hashes for its input datasets and saved artifact, the random seed and runtime library versions. Licence and preprocessing-version provenance remain follow-up work.
- Per-language holdout metrics are reported when the holdout file contains language labels. These remain synthetic diagnostic metrics, not estimates of real-world performance.
- The current Indian-language message corpus is synthetic and template-limited. Production claims require independently collected, legally usable, human-labelled examples, with source provenance, consent/licensing review, language labels, and time-aware evaluation where timestamps are available.
- The brand classifier remains an auxiliary signal trained on synthetic lookalike domains. Deterministic hostname analysis and curated official-domain references remain the primary brand evidence.

