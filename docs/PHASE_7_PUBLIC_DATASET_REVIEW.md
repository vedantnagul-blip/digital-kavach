# Phase 7 public message dataset review

**Review status:** metadata/preview screening only. No candidate below is approved as independent test data or automatically imported into the training pipeline.

**Why this review exists:** the current repository has synthetic Indian-language examples and the UCI SMS Spam Collection. A new public dataset can help training only after provenance, licence, label quality, source overlap and language composition are checked. A public download is not automatically independent or representative.

## Candidate screening

| Candidate | Publisher-reported size / licence | Useful coverage | Risks and permitted role |
|---|---|---|---|
| [ScamShield](https://huggingface.co/datasets/hindavipatil/scamshield-dataset) | 69,300 rows; MIT declared by dataset card | English, Hindi and Hinglish; source-dataset field is available | Mixed-source collection including synthetic Indian examples. Source-family overlap with existing corpora must be removed before training/evaluation. Candidate for training after row-level audit; not an independent test set by default. |
| [Indian Cyber Scam PhoneCall Hinglish Dataset](https://huggingface.co/datasets/ysangam/Indian_Cyber_Scam_PhoneCall_Hinglish_Dataset) | About 10,000 rows; Apache-2.0 declared by dataset card | English, Hindi and Hinglish; described as SMS/call/WhatsApp scam material | Preview contains highly templated/repeated examples and provenance is not sufficiently established for real-world claims. Candidate for exploratory training only after full inspection, deduplication and label review. Not an independent benchmark. |
| [Bolewara Hinglish Scam Text](https://huggingface.co/datasets/bolewara/hinglish-scam-text-dataset) | 3,787 rows; CC-BY-4.0 declared | Limited Hinglish examples | English portion is substantially derived from the UCI SMS Spam Collection already represented in this project; Hinglish scam/safe subsets are small. Do not add wholesale; only consider demonstrably novel rows with attribution. |
| [Indian Scam SMS Synthetic Audited](https://huggingface.co/datasets/Ridham115/indian-scam-sms-synthetic-audited) | 1,580 rows; CC-BY-4.0 declared | English, Hindi, Hinglish and Marathi-English | Entirely generated/synthetic according to its card. Use only for stress tests or clearly labelled synthetic augmentation. Never use as independent real-world evaluation. |
| [SEERIE](https://huggingface.co/datasets/) | Dataset card reports a large multilingual corpus; CC-BY-4.0 stated | Multilingual conversations | Template/synthetic limitations and a dataset-viewer schema issue were observed during screening. Defer until the exact repository, files, provenance and schema can be independently inspected. |

The sizes and licences above are publisher-card claims, not an independent legal opinion or a completed row-level audit. Verify the current dataset card and licence file at the time of download. Preserve the dataset version/revision and a SHA-256 hash for every imported artifact.

## Decision

1. **Do not import any candidate into the protected external test set.** This prevents training/evaluation contamination.
2. ScamShield and the 10k Hinglish dataset may be investigated as training candidates after complete source-family and near-duplicate analysis.
3. Bolewara must be checked against the already-used UCI SMS Spam Collection; only unique, correctly attributed rows could be considered.
4. The synthetic audited dataset may be used only in a separately labelled synthetic stress suite.
5. SEERIE remains deferred pending schema and provenance verification.
6. No private SMS, WhatsApp, email or personal communications are required for this screening. Do not scrape private communications or collect personal messages without an appropriate lawful basis and consent.

## Required import gate

Before any candidate is added to training, create a reproducible audit record containing:

- exact dataset repository and immutable revision/commit;
- exact licence file and permitted training, modification and redistribution uses;
- source dataset for each row where available;
- raw file SHA-256, row count and schema;
- label mapping and documented ambiguous/unknown-label policy;
- language and code-switching distribution;
- exact and normalized-text duplicate counts;
- near-duplicate/template-family overlap against every existing train, validation and test source;
- PII scan/removal process and reviewer sign-off;
- train-only disposition for data with uncertain independence.

A dataset must be excluded from independent evaluation if its provenance is unknown, its rows overlap training sources, or its labels cannot be trusted. Do not infer that an unlabelled or absent message is safe.

## Release impact

This review improves dataset governance but **does not close Phase 7.2, 7.3 or 7.4**. Those remain blocked until a sufficiently representative, independently labelled validation set exists and is kept separate from training. Without that evidence, false-positive rates, multilingual generalization and calibrated thresholds cannot be claimed honestly.
