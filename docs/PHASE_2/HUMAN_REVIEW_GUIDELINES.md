# Phase 2 — Independent human-review guidelines

## Reviewer independence

- Use at least two reviewers for each high-impact message label; reviewers must not see model predictions, model scores or one another's initial labels.
- Use pseudonymous reviewer IDs. Record reviewer training/version and review timestamp.
- A third adjudicator resolves disagreement. If unresolved, label `unknown` and exclude from supervised training/evaluation.
- Reviewers must not be the sole authors of synthetic examples they approve as real data.

## Allowed review material

Review only source records whose acquisition, processing and display rights are approved. Do not paste private SMS, WhatsApp, email, call transcripts, credentials, OTPs, bank details or other personal data into the repository or a public issue. Mask PII in the review UI and preserve the raw source only in restricted storage if retention is permitted.

URLs must be defanged in review tools (for example, replace dots and schemes) and must never be clickable. Reviewers must not open suspicious URLs or download attachments.

## Label taxonomy

Use a multi-axis annotation rather than forcing every record into scam/safe:

- **Primary class:** `scam`, `spam_unsolicited`, `phishing_url`, `malware_distribution_url`, `legitimate`, `unknown`.
- **Intent / technique:** credential theft, payment/UPI collect deception, impersonation, fake KYC, remote-access coercion, investment/job/task fraud, delivery/customs lure, digital-arrest extortion, romance/social engineering, benign transactional, marketing spam, other.
- **Evidence basis:** source_verified, publisher_label, corroborated_public_case, reviewer_inference, synthetic.
- **Confidence:** high, medium, low. Confidence is not a probability and must have rubric-based meaning.
- **Review status:** pending, reviewed_agree, adjudicated, rejected, needs_redaction.

Do not infer `legitimate` from absence in a threat feed. For URLs, use `unknown` unless there is positive benign evidence from an appropriate source and observation window.

## Reviewer decision rubric

A scam label requires evidence of deceptive intent or a clearly documented malicious campaign, not merely urgency, a URL, a financial brand name, spelling errors, or an unfamiliar sender. A legitimate label requires a trustworthy source or verified context; neutral wording alone is insufficient.

Reviewers should identify:
- who is allegedly contacting the recipient and whether identity is verified;
- what action/payment/data is requested;
- coercion, urgency, secrecy or threat language;
- URL/UPI/phone/account indicators, without activating them;
- independent corroboration and timestamp;
- uncertainty and alternative benign explanations.

## Quality controls

- Randomly double-review at least 20% of routine records and 100% of high-risk/ambiguous records.
- Measure inter-annotator agreement (Cohen's kappa for two reviewers where assumptions fit; otherwise Krippendorff's alpha) and publish confidence intervals/sample counts.
- Audit disagreement by language, script, scam family and source.
- Re-review a random sample after taxonomy changes.
- Track reviewer drift and label changes; never overwrite prior annotation decisions.

## Output

- The generated review packages contain only train/validation records, never protected-test rows. Samples are deterministically stratified (up to 25 records per publisher-label class); publisher labels are hidden so both reviewers annotate independently without label anchoring.
- SMS excerpts are heuristically redacted for email addresses, phone-like values, OTPs and long numeric strings. URL excerpts are defanged and query/fragment components are omitted. These are best-effort safeguards, not a guarantee that every personal identifier has been removed.
- If any personal data remains visible, stop reviewing that record and mark `needs_redaction`. Do not copy raw text or URLs into notes, issues, commits or public artifacts.
- The package includes separate fields for two independent reviewers and a third adjudicator. Do not fill in another reviewer’s fields or reveal the publisher label before independent decisions are recorded.

Every reviewed row must have immutable record ID, source/acquisition ID, reviewer IDs, independent decisions, adjudication, label taxonomy version, rationale code, confidence, redaction status and timestamp. No raw personal data should be copied into reviewer notes.
