# Phase 8 — auxiliary public dataset intake

**Purpose:** add useful public material for development without weakening the independent-evaluation standard.

## Approved auxiliary message source

The repository `jeyadev-jd/ScamShield` describes a public Indian SMS corpus with 6,985 real-origin rows and declares MIT for its dataset. Its README also states that the Indian source collections use spam/ham labels and that the promotional-spam versus smishing distinction is assigned by keyword rules with spot-checking, rather than full independent hand-labelling. The publisher further notes that the corpus is English and romanised text, not Devanagari multilingual coverage.

Digital Kavach therefore registers this source as:

- `source_key=scamshield_public_indian_messages`
- `enabled_by_default=false`
- `verification_status=partially_verified_auxiliary`
- Allowed role: auxiliary training/development and robustness analysis after schema, provenance, licence and duplicate checks.
- Forbidden role: independent holdout, benchmark ground truth, or evidence for a real-world accuracy claim.

The publisher's row count is a source-reported figure, not a Digital Kavach verified count. No data file has been copied into this repository by this change. At import time, record the exact upstream commit, exact file path, SHA-256, row count, original labels, label method, language, origin, and licence notice. Keep source labels immutable. Any derived label must be stored in a separate column with an explicit derivation method.

## Required handling before training

1. Manually obtain the exact data file from the upstream repository and inspect its data README and licence notice.
2. Confirm the file contains only the publisher-described real-origin rows; exclude synthetic/template-generated rows.
3. Preserve the upstream label and any `label_method` / provenance fields. Do not convert generic `spam` into confirmed fraud.
4. Normalize into a separate processed file; never modify the upstream raw file.
5. Deduplicate against all existing Digital Kavach train, validation and holdout partitions before any split. Record removed counts and hashes.
6. Use the corpus only in training/development or a clearly named auxiliary robustness report. It must not enter the untouched independent test set.
7. Report results separately by original label provenance. Never merge auxiliary results into a headline accuracy number.

## Why it does not close Phase 8.9

This corpus can add Indian-context wording and may improve development coverage, but it does not provide a representative, independently human-labelled, multilingual Indian scam holdout. Its publisher explicitly documents partly rule-derived labels and limited language/script coverage. It cannot establish Hindi, Marathi, Devanagari or real-traffic accuracy.

## URL temporal benchmark

The existing PhiUSIIL research dataset has no per-record observation timestamp. It can support grouped-domain research evaluation but cannot establish future-campaign performance. Current threat feeds can supply new phishing observations, but a valid temporal benchmark additionally needs:
- immutable collection snapshots with UTC timestamps and source/version metadata;
- independently collected benign full URLs from the same time windows (not just popular root domains);
- exact URL and registered-domain deduplication across partitions;
- a time cut-off fixed before model evaluation;
- verified labels and a documented observation/expiry policy.

Do not use Tranco popularity as verified benign ground truth. Do not infer a URL's first-seen time from the date the feed was downloaded.

## Phase 8 gate status

| Gate | Status | What closes it |
|---|---|---|
| Code correctness, label semantics, evaluation guards and provenance | Implemented; CI evidence tracked in Phase 8 PR | Keep tests and training workflow green |
| Indian-language independent message holdout | Open | Consent-compliant, human-labelled, representative holdout with per-language support |
| Independent time-separated URL benchmark | Open | Timestamped phishing and matched benign full-URL snapshots |
| Statistically supported real-world accuracy | Open | Evaluation on both independent holdouts with confidence intervals and disclosed class balance |

**Important:** auxiliary data registration is a completed governance/code task, not a claim that the three evidence gates have been met.
 
## Sources

- ScamShield publisher repository: https://github.com/jeyadev-jd/ScamShield
- Publisher data instructions: https://github.com/jeyadev-jd/ScamShield/blob/main/data/raw/README.md
