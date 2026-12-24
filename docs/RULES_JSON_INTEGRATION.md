# Supplied rules.json integration

## Source and inventory

The supplied source is preserved as a normalized structured JSON snapshot in
`knowledge_base/imported_rules_v5_original.json`. It identifies itself as
version `5.0.0-maximum-500-defense`, updated `2026-09-20`. It declares five
source groups: Kaggle SMS Spam Collection (UCI), Indian I4C Cybercrime Reports
2023-24, RBI/NPCI advisories, CISA/FBI IC3 reports and APWG phishing trends.
These are retained as supplied metadata, not independently verified
per-rule provenance.

The file contains 594 rules:
- 572 `regex`
- 15 `keyword_proximity`
- 4 `url_domain_rule`
- 2 `upi_rule`
- 1 `structure_rule`

There are 10 families. Every rule has an ID, family, type, pattern, numeric
weight, localized hint (English/Hindi/Marathi), and description. No separate
severity or per-rule language label is supplied. The migration does not invent
either.

## Compatibility and runtime policy

The original native knowledge base remains intact. Imported records are added
under `imported_rules` in `knowledge_base/indian_scam_patterns.json`, in their
source schema. The adapter in `detection/imported_rule_engine.py` supports
all five declared rule types and all seven distinct structured condition
identifiers. Patterns are compiled lazily; malformed patterns are ignored
safely at scan time and remain in the preserved source copy. Input is bounded
by the existing 50,000-character scan limit. URL-domain rules use URL host/path
context; UPI rules require collect/receive/approval or an explicit claimed-brand
versus payee mismatch; UTR structure rules require a reference context and a
non-12-digit number.

Imported weights are **not severity levels**. Matches retain their original
rule IDs in the explanation and are aggregated once across families with a
20-point total cap. They cannot alone create a critical verdict. Existing native
patterns, URL/domain checks, brand analysis and local model evidence remain.

A separate four-part behavioural convergence check recognizes bank/account
context + unusual activity or access restriction + verification action +
service-retention pressure, even when sentence wording changes. It emits a
bounded 38-point moderate signal (suspicious, not confirmed malicious). Tests
cover two unseen paraphrases and a benign bank-notice hard negative.

## Validation limits

The integration report is `reports/rules_json_integration_report.json`.
The migration validated unique IDs, supported rule types, required fields,
numeric weights and regex syntax. This is schema/syntax validation, not a
formal ReDoS proof. The current adapter uses Python's regular-expression
engine; input length is bounded but this is not a hard execution timeout.
A dedicated regex timeout or guaranteed linear-time matcher remains a
hardening opportunity.

This integration does not create training examples, retrain the message model,
or claim paraphrase generalization. Existing local char/word TF-IDF training
remains separate and requires campaign-grouped, human-reviewed unseen data
before any generalization claim.

Run:
```powershell
python -m pytest -q
python main.py scan --type message --no-log --value "Your KYC will expire soon"
```

The source's named datasets/advisories and licensing claims require
source-by-source verification before redistribution or training use.
Digital Kavach remains a development/validation build, not certified
production software.
