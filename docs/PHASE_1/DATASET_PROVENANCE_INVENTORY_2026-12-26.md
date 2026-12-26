# Phase 1 — dataset provenance and licence inventory

**Audited main:** `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**Scope:** Existing repository metadata, historical collection reports, validation templates and candidate review documents. This is an inventory only; Phase 1 does not download, acquire, regenerate, train on, or replace datasets.

## Current tracked evidence

- `data/raw/`, `data/processed/` and `data/external/` contain only `.gitkeep` placeholders in the audited tracked tree.
- `data/synthetic/` contains three committed synthetic Indian-message CSV files.
- `data/validation/` contains templates and an approval template, not a populated independently reviewed corpus.
- `data/reports/collection_report.json` records a historical collection run from 2026-12-14. It is a report, not the raw source archives.
- `data/reports/last_update.json` records a historical successful update (`20261214.7`) and SHA-256 values for processed artifacts, but the corresponding processed files are not present in the audited tracked tree. Those hashes cannot be reverified against absent bytes.
- The dataset registry explicitly states it is metadata and does not prove a download or approval.

## Registered source inventory

| Source | Recorded purpose / label semantics | Licence and use notes in repository | Historical status / risk | Phase 1 disposition |
|---|---|---|---|---|
| PhiUSIIL Phishing URL | URL model dataset; 235,795 rows reported (134,850 legitimate / 100,945 phishing). | CC BY 4.0; attribution required. | Historical collection report says downloaded. Dataset has severe collection artefacts: all legitimate rows had `URLSimilarityIndex=100` and `IsHTTPS=1`; duplicate URLs; no timestamp for temporal split; HTML/page fields unavailable at inference. | Metadata verified; raw bytes not in tracked tree. Keep leakage limitations explicit; no new acquisition. |
| LegitPhish | Independent URL benchmark candidate; publisher reports 101,219 rows, including one unlabelled row. | Exact dataset-level licence not verified; usage/redistribution rights unresolved. | Metadata screened; bulk download blocked by publisher endpoint challenge in prior review. | Disabled; not an independent test corpus in this repository. |
| UCI SMS Spam Collection | English ham/spam baseline; 5,574 rows reported. | CC BY 4.0; attribution to Almeida & Hidalgo. | Historical collection report says downloaded. Old, mostly English, ~403 duplicates; spam is not equivalent to Indian fraud. | Metadata verified; cannot support Indian-language real-world accuracy claims. |
| PhishTank online-valid | Community-verified URLs, verified=yes and online=yes at feed snapshot. | Terms point to Cisco EULA; commercial use note and rate limits recorded; recheck current feed terms before redistribution. | Historical report records 41,981 records. Feed is time-varying and only covers reported/verified live URLs. | Historical feed collection recorded; raw snapshot not in tracked tree; absence is not safety. |
| URLhaus | Malware-distribution URLs, not phishing labels. | Free tier not-for-profit; commercial use may require paid subscription; AI/ML training rights require direct written confirmation per existing review. | No auth key; disabled; no data collected; keyless endpoint retired. | Disabled; do not collect or train without explicit rights review. |
| OpenPhish Community Feed | Automated current phishing URL feed; not human verified. | Non-commercial use only for community feed. | Historical report records 300 rows; collection report notes non-commercial opt-in; current registry disables by default. | Treat as suspicious/unverified only; no commercial or independent-ground-truth claims. |
| Tranco top-1M | Popularity ranking; no safety label. | Combined list licence not stated; input rankings have mixed licences, including non-commercial sources. | Historical report records one million rows. Popularity is not a benign label; can include malicious domains. | Use only as popularity/control evidence with explicit limitations; commercial redistribution rights unresolved. |
| I4C / NCRP advisories | Narrative fraud modus-operandi and awareness material, not a labelled dataset or public complaint API. | Government reuse terms not verified; attribution/reuse restrictions apply. | Prior report records four mixed advisory records; source portal access was unreliable. | Research/taxonomy evidence only; no private NCRP access or ground-truth claim. |
| CERT-In advisories | Technical security advisories, not scam-message labels. | Government reuse terms not verified. | No structured listing verified in prior source review. | Reference only; no automatic conversion into labelled scam examples. |
| CyberDost | Public awareness posts/infographics. | Platform terms and reuse rights not verified. | No verified record count. | Do not scrape or redistribute without rights review. |
| Curated Indian scam knowledge base | Project-authored behavioural patterns with source/origin metadata. | Project-authored; advisory-derived behaviour should be attributed. | Synthetic examples are not prevalence evidence. | Retain origin/verification labels; do not present synthetic cases as real incidents. |
| Curated Indian message corpus | Synthetic scam/safe messages in English, Hindi, Marathi and code-mixed forms. | Project-authored synthetic content. | Three synthetic CSVs are tracked. Template diversity is limited and may cause overfit. | Synthetic-only; use for development/stress testing, not deployed accuracy claims. |

## Historical collection and model evidence

The committed collection report records a 2026-12-14 execution with:
- PhiUSIIL and UCI SMS source archives downloaded;
- PhishTank online-valid feed downloaded;
- OpenPhish community feed downloaded under non-commercial opt-in;
- Tranco ranking downloaded;
- URLhaus disabled because no auth key was configured;
- LegitPhish bulk download skipped because of an access challenge;
- I4C/CERT-In advisory research partial.

The committed `last_update.json` records historical processed-file hashes and counts. Since the underlying raw/processed files are not in the current tracked tree, these records do not establish that those bytes are currently available or that hashes can be independently recomputed now.

Three model metadata JSON files are tracked (URL, Message and Brand), but no `.joblib` model artifact is tracked. Metadata contains historical metrics and warnings:
- URL model: historical PhiUSIIL-derived model; output is a signal, not proof of fraud.
- Message model: majority of Indian-language examples synthetic; a 14-row synthetic holdout reported a 20% false-positive rate.
- Brand model: trained entirely on synthetic `.example` lookalikes; auxiliary weak signal only.

These metadata files are not model binaries, not model-readiness proof and not a production-accuracy certification.

## Additional candidate message datasets screened

`docs/PHASE_7_PUBLIC_DATASET_REVIEW.md` records metadata/preview screening only for ScamShield, Indian Cyber Scam PhoneCall Hinglish Dataset, Bolewara Hinglish Scam Text, Indian Scam SMS Synthetic Audited and SEERIE. None is approved as independent test data or automatically imported. Candidate licences/sizes are publisher claims and require fresh verification before acquisition.

## Provenance and licensing gaps

1. No immutable raw-source archives are tracked in the audited main tree.
2. The historical collection report has source-level notes, but complete raw-byte verification and row-level source lineage cannot be reconstructed from the tracked artifacts alone.
3. Exact rights for LegitPhish, Tranco, government advisories, CyberDost and URLhaus AI/ML training remain unresolved or require current source verification.
4. OpenPhish community feed is non-commercial only; URLhaus is disabled; public availability is not a licence grant.
5. No independently sourced, human-reviewed Indian-language validation corpus is present in `data/validation/`.
6. Historical model metrics are not a substitute for a protected independent test set, temporal evaluation or calibrated deployed performance.

## Gate result

**Repository metadata inventory: PASS.**  
**Historical collection evidence inspection: PASS with date/snapshot limits.**  
**Current raw-byte provenance, row-level lineage, complete licence/legal approval and independent validation approval: PARTIAL / BLOCKED.**

No dataset was downloaded, acquired, modified or trained in Phase 1. Phase 2 remains blocked until Phase 1 is accepted.
