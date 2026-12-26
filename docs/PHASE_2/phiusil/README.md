# PhiUSIIL feature inventory

The complete 56-column inventory, excluded-feature register and URL-only candidate allowlist are generated from the immutable acquired CSV snapshot during the Phase 2 workflow and retained in its Actions artifact under artifacts/phase2/phiusil/.

The publisher describes PhiUSIIL as containing URLs and corresponding webpages, and explicitly states that features are extracted from webpage source code and URLs. Therefore, do not assume every column can be reproduced from a URL string alone.

The generated allowlist is deliberately fail-closed:
- production_enabled is false;
- approved_features is empty;
- URL lexical/host columns are candidates only;
- ambiguous, page-derived, identifier and target fields remain excluded;
- independent reviewer approval and inference-parity tests are required before any allowlist is populated.

The generated inventory must be tied to the raw snapshot SHA-256 in the audit report. Do not hand-edit generated outputs or claim independent approval from automated classification.
