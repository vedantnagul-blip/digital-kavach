# Independent multilingual message validation

This folder is reserved for an independently sourced and human-reviewed validation
corpus. Do not commit private SMS, WhatsApp, email, phone-call transcripts or other
personal communications. Use only public sources whose exact licence permits the
intended processing and record the immutable source revision.

## CSV schema

Use the header from `message_validation_template.csv`:

- `text`: message body, only when redistribution and processing are permitted.
- `label`: `scam` or `safe`; do not infer safe from absence in a threat feed.
- `language`: `en`, `hi`, `mr`, or `hinglish`.
- `origin`: `public_dataset`, `public_advisory`, or `public_report`; synthetic rows are rejected.
- `source_id`, `source_revision`, `license`: traceable source, immutable revision and exact licence identifier.
- `reviewer_id`, `review_status`: pseudonymous human reviewer and `approved` status.
- `split`: `calibration` or `test`; test rows must remain untouched until final evaluation.

## Audit

```powershell
python scripts/audit_message_validation.py data/validation/your_reviewed_corpus.csv
```

The audit checks schema, required provenance, label/language coverage in both partitions,
exact duplicates and exact overlap between calibration and test splits. A passing audit is only a candidate for manual sign-off; it
does not establish representativeness, independent source families, near-duplicate
absence or real-world accuracy. Keep this file out of training until the dataset
owner/licence, PII handling, source overlap and reviewer decisions are approved.

Keep raw data out of Git if its licence or privacy terms do not permit redistribution.
