# Phase 8 — Model improvement, training and evaluation

**Status: implementation hardening completed in this branch; real-world validation remains data-blocked.**

This phase improves the reproducibility and correctness of the locally trained URL, message and brand models. It does not claim that Digital Kavach is production-certified or that the current dataset measures current Indian scam prevalence.

## Implemented controls

### 1. Label semantics
- The PhiUSIIL source convention is explicitly converted during cleaning: source label `0` (phishing) becomes internal label `1`; source label `1` (legitimate) becomes internal label `0`.
- The message pipeline uses internal `1 = scam/phishing`, `0 = legitimate/safe`.
- Unknown text labels are rejected instead of silently becoming safe.
- Tranco records are labelled `0` only as weak popularity controls; popularity is not a verified safety label.

### 2. Positive-class correctness
- Training/evaluation selects probability columns using the estimator's explicit `classes_` metadata.
- Binary decision margins are oriented toward internal positive class `1`, including estimators whose class order is `[1, 0]`.
- Inference rejects models that do not expose the expected positive class rather than treating another class as phishing.
- Prediction failures retain the existing fail-safe zero-score behaviour; the rule and knowledge-base detectors remain active.

### 3. Leakage controls and model selection
- URL data is split by registered domain, with train/validation/test groups kept disjoint.
- URL feature caches are bound to the ordered URL digest and exact feature schema.
- URL candidate selection uses validation metrics and a Tranco validation control set; the held-out URL test partition is not used for selection.
- Message partitions group synthetic template/pattern families and normalized real-message duplicates.
- Synthetic message holdout overlap is filtered before evaluation.
- Brand lookalike variants are grouped by brand family and the brand classifier remains an auxiliary signal only.
- Tranco training, validation and holdout controls are separated. Tranco is not represented as verified benign ground truth.

### 4. Reproducibility and provenance
Model metadata now records:
- SHA-256 hashes and byte sizes for every input dataset file.
- SHA-256 hash for the saved model artifact.
- Preprocessing version, random seed, Python and core ML library versions.
- Source registry references, declared licence, restrictions, verification status and evidence URLs where a registry source applies.
- Code commit SHA when the training run is executed in a GitHub environment that supplies `GITHUB_SHA`. Local runs may leave this field null.

The source registry's licence text is recorded as declared metadata, not a legal determination. Where a licence is uncertain, that uncertainty remains visible and redistribution must not be assumed permitted.

### 5. Evaluation input validation
- Evaluation rejects empty datasets, mismatched prediction lengths, non-binary labels and non-finite score values.
- Metrics are computed from actual held-out predictions, not copied or fabricated values.
- Tests cover positive-class ordering, decision-margin orientation, provenance integrity and invalid evaluation inputs.

## Data and accuracy limitations that remain

These cannot responsibly be closed by changing code alone:

1. The Indian-language message examples are synthetic and limited in diversity. They do not establish Hindi, Marathi or Hinglish real-world accuracy.
2. The UCI SMS Spam Collection is old, English-centric and not specific to modern Indian financial scams.
3. PhiUSIIL is a static research dataset without a time column. Grouped domain splits reduce leakage but cannot establish performance on future phishing campaigns.
4. Tranco popularity controls are not verified safe domains. Their false-positive rate is a diagnostic, not a true benign benchmark.
5. PhishTank external evaluation is a feed-based phishing recall-like diagnostic; it is not a representative, independently labelled benchmark.
6. Brand model positives are synthetic lookalike domains. Its metrics must not be interpreted as real-world brand-impersonation accuracy.
7. A calibrated probability claim is not made. Model scores are evidence signals and must not be described as the probability that a message or URL is a scam.

## Phase 8 exit criteria

| Requirement | Status |
|---|---|
| Explicit internal label semantics | Implemented |
| Correct positive-class score selection | Implemented |
| Decision-function class orientation | Implemented |
| Domain/template grouped splits | Implemented |
| Validation-only candidate selection | Implemented |
| Evaluation input validation | Implemented |
| Dataset/model hashes and runtime provenance | Implemented |
| Declared source licence/restriction manifest | Implemented |
| Representative human-labelled Indian message holdout | Blocked: dataset not available |
| Time-separated, independently verified URL benchmark | Blocked: dataset not available |
| Statistically supported real-world accuracy claim | Not established |

## Safe next steps

To close the data-dependent gates, collect or obtain a legally usable, consented and independently labelled corpus. Keep raw messages private, redact personal identifiers, record language and source provenance, split by time and scam campaign/template family, and preserve an untouched holdout. Do not use private messages as training data without informed permission. Report per-language precision, recall, false-positive rate, false-negative rate, support and confidence intervals.

**Conclusion:** Phase 8's code-level correctness, evaluation safeguards and reproducibility work are implemented. Phase 8 is not fully validated as a real-world model-quality milestone until the blocked independent datasets are available and evaluated.
