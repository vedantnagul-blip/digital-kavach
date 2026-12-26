# Independent review adjudication protocol

Two reviewers submit sealed, independent decisions against the same immutable package hash. Compare decisions only after both are timestamped and locked.

- Agreement: record the shared decision and both rationales.
- Disagreement: assign a qualified adjudicator who did not prepare the dataset or either initial review.
- Adjudication: record disputed record IDs, both original decisions, adjudicator identity/qualification, evidence considered, final decision, rationale and UTC timestamp.
- Unresolved: mark INDETERMINATE and keep the affected group quarantined.
- Redaction concern: stop review of the affected sample, create a corrected package version and invalidate the prior package hash for subsequent review.

Never overwrite prior decisions. Preserve immutable versions and an audit trail. Report raw agreement and class-specific disagreement counts; do not present a single agreement statistic as proof of label validity.
