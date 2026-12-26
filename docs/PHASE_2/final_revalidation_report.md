# Phase 2 final revalidation report

## Repository snapshot
- Revalidated base branch: phase2/run-validation-on-main-2026-12-26 at d728a84fc2af9622857974b7b8e3ca0fdf687058.
- Main at revalidation: fbae38e411c8a9e9cd779d010db675af4f728a95.
- PR #38: merged.
- PR #39: open at revalidation; adds Phase 2 workflow push validation on main.
- PR #39 Python test runs 51982813838 and 51982813861: success.
- PR #39 Phase 2 acquisition run 51982800410: pending at revalidation; success must not be inferred.
- Main Python test runs 51982620808 and 51982620929: success.
- Prior Phase 2 technical workflow 51982188540: success.
- Technical CI does not establish the five external approvals.

## Verified baseline controls
- Two controlled UCI snapshots are used: SMS Spam Collection and PhiUSIIL.
- Raw snapshots are acquired into workflow artifacts, not committed to Git.
- Snapshot hashes, byte counts, manifests and row provenance are validated in CI.
- Exact normalized SMS-message and registrable-domain grouping is checked for cross-split overlap.
- Blind review packages are stratified from train/validation only, hide publisher labels and exclude protected-test rows.
- SMS ham maps to unknown and spam remains spam, not confirmed fraud.
- PhiUSIIL feature inventory identifies URL lexical/host candidates, ambiguous engineered/population fields and page-derived/unproven fields.
- No model training or performance claims are part of Phase 2.

## Five unresolved acceptance gates
1. Independent human review and adjudication: no completed independent reviewer decisions supplied.
2. Legal/terms approval: no authorized approval of intended training, retention, commercial use or redistribution supplied.
3. SMS campaign/near-duplicate review: exact grouping exists, but campaign/template metadata is insufficient to establish complete campaign independence.
4. PhiUSIIL URL-only feature approval: candidate inventory exists, but independent feature-collection and inference-parity review is outstanding.
5. Protected-test custody: manifests/policies exist, but no named custodian appointment and access authorization supplied.

## Known source limitations
- UCI SMS is historical and not an Indian-specific fraud ground-truth corpus.
- SMS campaign/template identifiers and reliable source-native event timestamps are unavailable.
- PhiUSIIL contains engineered and page-derived features; URL-only compatibility requires independent review.
- Green technical CI does not establish legal rights, reviewer agreement or custodian authorization.

## Decision
PHASE2_NOT_ACCEPTED. Technical evidence is substantially implemented, but all five governance gates remain pending. Phase 3 training is not authorized.
