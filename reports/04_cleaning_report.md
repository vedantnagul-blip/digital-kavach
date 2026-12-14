# Phase 4 - Dataset cleaning report

Executed: 2026-12-14T20:41:25+00:00 -> 2026-12-14T20:41:36+00:00

| Step | Metric | Value |
|---|---|---|
| phiusiil_urls | raw_rows | 235795 |
| phiusiil_urls | after_url_dedup | 234689 |
| phiusiil_urls | exact_duplicates_removed | 1104 |
| phiusiil_urls | conflicting_url_groups_removed | 1 |
| phiusiil_urls | empty_domains_removed | 0 |
| phiusiil_urls | conflicting_domain_groups_removed | 119 |
| phiusiil_urls | final_rows | 233324 |
| phiusiil_urls | class_counts | {'0': 134671, '1': 98653} |
| phiusiil_urls | unique_domain_groups | 175389 |
| phiusiil_urls | source_sha256 | a236549cd369cd80bd478ff8e1779cbf44c58d5c3f79f7a51a1adbed7d06d1c6 |
| sms_spam | raw_rows | 5574 |
| sms_spam | malformed_rows | 0 |
| sms_spam | input_rows | 5574 |
| sms_spam | output_rows | 5159 |
| sms_spam | exact_duplicates_removed | 415 |
| sms_spam | empty_removed | 0 |
| sms_spam | conflicting_label_groups | 0 |
| sms_spam | conflicting_rows_removed | 0 |
| sms_spam | class_counts | {'0': 4517, '1': 642} |
| indian_synthetic | raw_rows | 152 |
| indian_synthetic | input_rows | 152 |
| indian_synthetic | output_rows | 152 |
| indian_synthetic | exact_duplicates_removed | 0 |
| indian_synthetic | empty_removed | 0 |
| indian_synthetic | conflicting_label_groups | 0 |
| indian_synthetic | conflicting_rows_removed | 0 |
| indian_synthetic | holdout_rows | 14 |
| indian_synthetic | train_holdout_overlap | 0 |
| phishtank_verified | input_rows | 41981 |
| phishtank_verified | output_rows | 41793 |
| phishtank_verified | exact_duplicates_removed | 156 |
| phishtank_verified | empty_removed | 0 |
| phishtank_verified | conflicting_label_groups | 16 |
| phishtank_verified | conflicting_rows_removed | 32 |
| phishtank_verified | final_rows | 41793 |
| phishtank_verified | submission_time_min | 2013-05-28T15:59:31+00:00 |
| phishtank_verified | submission_time_max | 2026-12-14T17:54:55+00:00 |
| openphish_suspicious | final_rows | 300 |
| openphish_suspicious | note | Automated feed, non-commercial use, NOT confirmed phishing. |
| tranco_popularity | raw_rows | 1000000 |
| tranco_popularity | processed_rows | 100000 |
| tranco_popularity | note | Popularity is not proof of safety. extracted from raw Tranco ZIP |

## Design decisions

- PhiUSIIL `URLSimilarityIndex` (100 for every legitimate row), `IsHTTPS` (1 for every legitimate row) and all HTML/page-derived columns were discarded; only the raw URL string is used for ML features.
- Exact duplicate URLs and URLs with conflicting labels are removed before splitting.
- Registered domains with conflicting labels are removed entirely to prevent domain leakage.
- Verified phishing, unverified suspicious and malware indicators are stored in separate files/categories.
- Raw source files are unchanged; SHA-256 recorded for the URL dataset.
- Synthetic Indian messages are labelled `origin=synthetic` and are never presented as real incidents.
