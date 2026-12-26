# Digital Kavach — Machine-Learning Model Inventory

**Audit baseline:** `main` commit `e208071bdea3fdccc126dbd025a5c61b8f1d3115`.

## 1. Executive summary

Digital Kavach has a local scikit-learn training and inference architecture for three model families:

1. Message classification.
2. URL phishing-like classification.
3. Auxiliary brand-lookalike classification.

These models are optional signals in a rules-first detection engine. They do not replace the rule engine, and their scores are not automatically real-world fraud probabilities.

**Critical tracked-tree fact:** no `.joblib` model binary is present in the audited Git tree. Three metadata JSON files exist, but `models/prediction.py` loads only `.joblib` files. Therefore, the committed tree does not prove that ML inference is available on a clean clone.

## 2. Model inventory

| Model | Training candidates / selected metadata | Features | Training data inputs | Runtime consumer | Artifact status |
|---|---|---|---|---|---|
| `message_model` | TF-IDF word Logistic Regression; TF-IDF char Logistic Regression; TF-IDF word LinearSVC; TF-IDF word Random Forest. Committed metadata records `tfidf_word_linear_svm`. | Word n-grams or character n-grams | `sms_messages.csv`, `indian_messages.csv`, `holdout_eval.csv` | `MessageDetector` via `predict_proba` | Metadata present; `.joblib` absent from tracked tree |
| `url_model` | Logistic Regression; Random Forest; HistGradientBoosting. LightGBM disabled due to CVE-2026-92786 until a verified upstream fix is available. Committed metadata records HistGradientBoosting. | 30 selected offline URL-string features | `url_dataset.csv`, Tranco validation/holdout controls | `URLDetector` via `predict_proba_features` | Metadata present; `.joblib` absent from tracked tree |
| `brand_model` | Character TF-IDF + Logistic Regression | Host/brand character n-grams | Brand-family examples, explicitly synthetic `.example` lookalikes | `DomainDetector` via `predict_proba` | Metadata present; `.joblib` absent from tracked tree |

## 3. Message model

### Feature builders

Implemented in `features/text_features.py`:

| Builder | Vectorization | Classifier |
|---|---|---|
| `build_word_pipeline` | `TfidfVectorizer(ngram_range=(1,2), min_df=2, max_features=20000, sublinear_tf=True)` | `LogisticRegression(class_weight="balanced")` |
| `build_char_pipeline` | `TfidfVectorizer(analyzer="char_wb", ngram_range=(3,5), min_df=2, max_features=40000)` | `LogisticRegression(class_weight="balanced")` |
| `build_svm_pipeline` | Word TF-IDF, 1–2 grams, min_df=2 | `LinearSVC(class_weight="balanced")` |

The training pipeline also defines a word-TF-IDF + RandomForest candidate.

### Training flow

Implemented in `models/training/train_all.py::train_message_models`:

1. Reads the UCI SMS and Digital Kavach Indian-message CSVs.
2. Marks source/origin metadata and merges rows.
3. Deduplicates messages and resolves conflicting-label groups.
4. Derives grouping keys from synthetic source/template/pattern IDs or normalized text.
5. Uses `StratifiedGroupKFold` to construct disjoint train, validation and test groups.
6. Filters exact/template overlap between the training pool and separate holdout.
7. Fits candidate models on train only.
8. Selects using validation F1 with a false-positive-rate guardrail.
9. Refits selected candidate on train + validation.
10. Evaluates test and separate holdout.
11. Writes the selected `message_model.joblib` and metadata with provenance.

### Runtime inference

Implemented in `detection/message_detector.py`:

- Loads `message_model` during detector initialization.
- If the artifact is absent or cannot load, rule/KB scanning continues.
- If loaded, `predict_proba` returns a positive-class score.
- A high score (current threshold in source: 0.75) emits a bounded ML signal; the model score by itself is not treated as a verdict.
- The engine uses emitted ML signals for scoring and avoids adding the diagnostic `ml_score` a second time.

### Evidence limitation

Committed `message_model.metadata.json` says most Indian-language examples are synthetic and explicitly warns against real-world accuracy claims. It also records an older random split description, while current trainer code uses grouped stratified splitting. Treat this metadata as a historical artifact requiring regeneration/verification against a model binary and training commit.

## 4. URL model

### Feature engineering

Implemented in `features/url_features.py::extract_url_features`:

- URL, host, path and query lengths.
- Dots, hyphens, digits, digit ratio and special characters.
- Subdomain count and IP-host indicator.
- Punycode/non-ASCII flags.
- Explicit port and URL user-info marker.
- Slash/query/percent-encoding structure.
- Suspicious file extension.
- Host and URL character entropy.
- Longest hostname token.
- Credential words in host/path.
- Registered-domain length, hyphen/digit flags.
- Brand token in path and fragment presence.

The ML feature list excludes `is_https`, `has_www` and `has_fragment` because of collection artifacts / leakage concerns. URL training is based on URL strings only; HTML/page-derived columns are excluded.

### Training flow

Implemented in `models/training/train_all.py::train_url_models`:

1. Reads processed URL dataset and registered-domain grouping.
2. Builds a cached feature matrix; cache key checks URL content/order and feature names.
3. Creates disjoint registered-domain train/validation/test partitions using GroupShuffleSplit.
4. Uses separate Tranco validation controls to evaluate over-flagging.
5. Trains Logistic Regression (with StandardScaler), Random Forest and HistGradientBoosting candidates. LightGBM is intentionally disabled pending an upstream security fix.
6. Selects on validation F1 subject to URL false-positive and Tranco-control flag-rate guardrails.
7. Refits selected model on train + validation, evaluates the held-out test once, and records separate Tranco holdout control metrics.
8. Saves `url_model.joblib` and a provenance-rich metadata JSON.

### Runtime inference

Implemented in `detection/url_detector.py`:

- Loads `url_model` if its `.joblib` exists.
- Builds the same feature vector used by training.
- Computes positive-class score.
- Suppresses ML evidence for bare homepage URLs and popular/verified domains due documented distribution shift.
- Emits a bounded ML signal only when the score is above the in-code threshold and applicability is in-distribution.
- The score is explicitly described as a signal, not a calibrated real-world fraud probability.

## 5. Brand model

### Training

Implemented in `models/training/train_all.py::train_brand_model`:

- Character-boundary TF-IDF (`char_wb`, n-grams 3–5).
- Logistic Regression with class balancing.
- GroupShuffleSplit by brand family so variants of one brand do not cross partitions.
- Synthetic generated lookalike data, using reserved `.example` domains.

### Runtime

Implemented in `detection/domain_detector.py`:

- Model is an auxiliary weak corroboration only.
- It is considered only when a plausible official-brand token is present and the domain is not already an exact official match.
- A high score emits a low-weight signal only if deterministic brand matching has not already identified a stronger homoglyph/typosquat/deceptive-subdomain match.
- Metadata states the model is trained entirely on synthetic `.example` lookalikes.

**Interpretation:** a perfect synthetic test score is not evidence of real-world brand-phishing accuracy. Keep this model weak until independently validated against real and hard-negative domains.

## 6. Training algorithms and status

| Algorithm / technique | Used? | Status | Where |
|---|---|---|---|
| TF-IDF word n-grams | Conditional | Active in training; model-dependent at inference | `features/text_features.py`, `models/training/train_all.py` |
| TF-IDF character n-grams | Conditional | Active in training; model-dependent at inference | Same |
| Logistic Regression | Conditional | Candidate model / brand classifier | `train_all.py` |
| LinearSVC | Conditional | Message candidate | `build_svm_pipeline`, `train_message_models` |
| Random Forest | Conditional | URL/message candidates | `train_all.py` |
| HistGradientBoosting | Conditional | URL candidate | `train_url_models` |
| LightGBM | Disabled | CVE-2026-92786 affects all releases through 4.7.0; re-enable only after a verified upstream fixed release | Not loaded or used |
| StandardScaler | Conditional | Used in URL LR candidate pipeline | `train_url_models` |
| GroupShuffleSplit | Yes | Active in URL/brand training | `train_all.py` |
| StratifiedGroupKFold | Yes | Active in message training | `train_all.py` |
| Validation candidate selection | Yes | Active | `_select_url_candidate`, `_select_message_candidate` |
| Positive-class orientation | Yes | Active | `models/prediction.py`; trainer score helper |
| Probability calibration | Conditional | Optional, hash-bound; message calibration tool | `scripts/calibrate_message_model.py`, `models/prediction.py` |
| Naive Bayes | No | Not implemented | Not found |
| XGBoost | No | Not implemented | Not found |
| Neural networks | No | Not implemented | Not found |
| Transformers / LLM | No | Not implemented | Not found |

## 7. Inference and calibration implementation

Implemented in `models/prediction.py`:

- `_model_file` restricts model names and ensures the resolved path remains inside the trusted model directory.
- `load_model` uses joblib and returns `None` when the artifact is missing or fails to deserialize.
- `available_models` enumerates actual `.joblib` files, not metadata JSON.
- `predict_proba` and `predict_proba_features` explicitly locate internal positive label `1`; they do not assume the second probability column is positive.
- Decision-function margins are oriented to class 1 and transformed with a sigmoid. An uncalibrated margin-derived score must not be described as a calibrated probability.
- `load_score_calibrator` accepts calibration only when the JSON schema and current model SHA-256 match.

The calibration script fits a Logistic Regression mapping (Platt-style sigmoid) to model scores and evaluates Brier score / expected calibration error. Promotion is opt-in and requires a dataset-bound human approval artifact. This calibration is not evidence that the overall end-to-end verdict score is calibrated.

## 8. Evaluation and provenance

- `models/evaluation/metrics.py::compute_metrics` validates inputs and computes accuracy, precision, recall, F1, confusion matrix, false-positive rate, false-negative rate and optional average precision.
- Trainer writes dataset SHA-256 hashes, model hash, source registry metadata, preprocessing version, package versions, seed and commit SHA where available.
- Message training reports per-language metrics where language metadata exists.
- URL training checks domain-group leakage and separate Tranco controls.
- Independent human-reviewed validation scripts are gates; they do not generate independent labels.

## 9. Artifact and reproducibility blockers

| Finding | Consequence |
|---|---|
| No tracked `.joblib` files | Clean checkout has no guaranteed ML inference. |
| Processed training CSVs are not tracked in `data/processed/` | Training is not reproducible from repository clone alone. |
| Message metadata describes older random split while current trainer uses grouped split | Metadata may not match current trainer/code revision. |
| URL metadata predates all current split/control metadata | Regenerate metadata with current code and artifacts. |
| Brand model data is synthetic-only | Do not claim real-world brand impersonation performance. |
| Message model Indian-language data is mostly synthetic | Do not claim real-world Hindi/Marathi/Hinglish accuracy. |

## 10. Safe local training commands

From repository root, after acquiring licensed source data and running the documented collection/cleaning workflow:

```powershell
python main.py clean
python main.py train
python main.py evaluate
python main.py status
```

The exact input datasets and source availability must be checked before running. Training was **not** executed as part of this audit, and no new model artifact or metric is claimed here.
