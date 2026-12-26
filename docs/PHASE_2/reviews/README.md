# Independent Phase 2 review package

This directory defines the review process. It contains no completed human reviews.

## Required process
1. The dataset owner appoints two qualified reviewers independent of data preparation and model development.
2. Each reviewer receives the same versioned blind package separately and records a decision before seeing the other review.
3. Reviewers must not open URLs. Suspected residual personal data is marked for redaction and escalated.
4. Disagreements are documented and resolved by an appointed adjudicator.
5. Retain signed decisions, reviewer identities/roles, UTC timestamps, package SHA-256, rubric version and adjudication rationale in restricted evidence storage.
6. Reviewers must not sign blank or pre-completed forms.

## Decision vocabulary
- ACCEPT: evidence supports the supplied publisher label for the stated task.
- REJECT: evidence contradicts the supplied publisher label.
- AMBIGUOUS: insufficient context to decide.
- NEEDS_REDACTION: potentially identifying or sensitive content remains.
- OUT_OF_SCOPE: sample does not support the intended Indian cyber-fraud task.

Ham is not proof of safety. Spam is not proof of financial fraud. A publisher-labelled benign URL is not automatically a verified safe site.

## Status
PENDING_EXTERNAL_REVIEW. No reviewer identities, decisions, or signatures are supplied by this repository.
