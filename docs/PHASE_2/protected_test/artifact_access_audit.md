# Protected-test artifact access audit

## Evidence

- Repository visibility: public.
- Phase 2 workflow run: https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51984718885
- Artifact: 17926037990, `phase2-uci-acquisition-51984718885`, 32,657,496 bytes.
- Created: 2026-12-26 17:47:37 UTC.
- Expiry: 2027-01-25 17:47:32 UTC.
- Workflow upload path at that run: entire `artifacts/phase2/` directory.
- Workflow run completed successfully and uploaded the artifact.

## Findings

1. Raw acquisition archives were included in the upload tree.
2. The audit output tree can contain row-level hashes, source locators, split manifests and review packages.
3. The current GitHub connector did not expose artifact ACL configuration or download/access logs; actual anonymous/unauthorized download access is therefore **NOT VERIFIED**.
4. The public dataset and public split algorithm make the derived protected-test partition reconstructable independently of this artifact.
5. Artifact retention duration does not provide confidentiality.

## Corrective control on the reconciliation branch

Future workflow publication is restricted to an explicit list of manifests, aggregate reports, candidate-only SMS output and feature inventory/allowlist files. Raw snapshots, row provenance, review packages and split manifests are excluded.

## Required owner action

A repository/security administrator must inspect artifact 17926037990's effective access and download history and decide whether to revoke/delete it. The artifact has not been deleted by this change because the existing evidence must be preserved pending an authorized disposition. Document the decision and resulting audit trail.

## Status

- Future broad artifact upload: **CORRECTED ON WORK BRANCH; CI PENDING**.
- Historical artifact access: **NOT VERIFIED**.
- Protected-test confidentiality: **BLOCKED**.
- Custodian appointment and authorization: **PENDING**.
