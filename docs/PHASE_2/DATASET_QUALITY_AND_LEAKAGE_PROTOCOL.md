# Phase 2 — Dataset quality and leakage protocol

## 1. Required row schema

Every candidate training/validation/test row must carry, at minimum:

`record_id, source_id, acquisition_id, raw_sha256, source_record_id, record_type, text_or_url, original_label, normalized_label, label_mapping_version, language, origin, event_time, observed_at, campaign_id, registrable_domain, template_id, duplicate_group_id, label_confidence, review_status, reviewer_id, preprocessing_version`.

Fields that do not apply must be null with a documented reason; do not fabricate event times, campaign IDs or reviewer decisions.

## 2. Deterministic quality checks

Every run emits machine-readable JSON plus a human-readable report containing:

- input files, source IDs, snapshot hashes, schema and pipeline version;
- row counts before/after every transformation;
- missing/empty values by column;
- invalid and unexpected labels, including original-label distribution;
- exact and normalized duplicates;
- conflicting-label groups and every quarantined row ID;
- malformed UTF-8/UTF-16, replacement-character counts, BOM handling and Unicode normalization changes;
- language/script distribution, code-mixed/unknown rates, and detector version;
- class, source, language, time-window and campaign balance;
- synthetic/real/advisory/control proportions;
- repeated sender/domain/campaign/template counts;
- label-confidence and human-review-status distributions;
- URL host/eTLD+1 validity, IP literal, punycode, shortener and redirect metadata when safely available;
- all excluded rows with stable reason codes.

A report must distinguish `0`, `not measured`, `not applicable`, and `unknown`. Missing evidence is not a zero count.

## 3. Duplicate and conflict handling

Run at least four levels:

1. Exact byte duplicate (raw source row bytes).
2. Exact semantic duplicate after conservative normalization (NFKC and whitespace normalization; preserve punctuation, digits, currency, URL path/query and case where meaningful).
3. Near-duplicate similarity (e.g. MinHash/SimHash or embedding-independent token shingles) with threshold and algorithm version recorded.
4. Campaign/template duplicate grouping using source metadata, sender/domain, URLs, repeated phrases and human review.

Never collapse different source observations without retaining all provenance edges. If duplicate records disagree on labels, quarantine the entire conflict group until adjudicated. Do not silently pick the majority label.

## 4. Leakage audit

Build group keys independently of model features. Report overlap across all partitions for:

- exact record and normalized record;
- registrable domain (PSL snapshot/version recorded);
- campaign identifier;
- message template / near-duplicate cluster;
- source family and publisher;
- sender or infrastructure cluster where permitted;
- observation/event time window.

The default primary split must be group-disjoint by registrable domain for URL rows and campaign/template cluster for message rows. For an independent evaluation, also hold out complete source families. Do not mix source-specific label conventions across partitions without a documented mapping.

A source-disjoint evaluation and a temporal evaluation answer different questions; report them separately. If a dataset lacks timestamps, explicitly mark temporal leakage as not measurable and do not pretend a random split is temporal.

## 5. Temporal integrity

- Preserve source-native event time and collection/observation time separately.
- Normalize timestamps to UTC without discarding original offset/string.
- Reject future timestamps beyond an explicit clock-skew tolerance.
- Never infer event time from file download time.
- Train on observations before validation and test cut-offs.
- Deduplicate across time while retaining first-seen and last-seen metadata.
- A URL that appears in a threat feed today must not be represented as known malicious before the source first observed it.

## 6. Class imbalance and representativeness

Report raw counts and rates; do not rebalance the protected test set. Training resampling, class weights or downsampling must be fitted/applied only within training folds. Report per-source and per-language metrics. A balanced synthetic test set does not represent deployment prevalence.

Indian-language evaluation must include English, Hindi (Devanagari), Marathi (Devanagari), Hinglish and other observed code-mixed forms only where actual examples exist. Do not infer language from geography or script alone. Keep unknown/mixed as explicit categories.

## 7. Acceptance thresholds

A candidate dataset fails acceptance if any of these hold:

- unknown source or missing immutable raw SHA-256;
- unverified licence/terms for intended use;
- missing or untraceable labels;
- invalid labels or unresolved conflicting-label groups;
- unreviewed PII/privacy risks;
- duplicate/near-duplicate/campaign leakage across partitions;
- domain/campaign/template/source overlap where the split policy requires disjointness;
- test partition has been used for tuning;
- synthetic data is represented as real or used as proof of real-world accuracy;
- unreported class/source/language imbalance;
- reproducibility metadata is incomplete.

Do not use arbitrary global row-count targets as acceptance. Quality is determined by traceability, diversity, independent evaluation and fit-for-purpose evidence, not sheer volume.
