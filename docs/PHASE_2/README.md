# Phase 2 — Dataset research, acquisition governance and quality validation

**Current main at live revalidation:** `f9f9ebb86df9b8061e253d1b3cdd8d1be55e02a6`  
**Closure work:** `phase2/complete-technical-governance-closure`  
**Status:** TECHNICAL CLOSURE INTEGRATION PR PENDING; PHASE 2 NOT ACCEPTED.

## Scope

Phase 2 establishes a lawful, reproducible, leakage-aware dataset foundation. It does not train models, claim model accuracy, or authorize Phase 3. Public availability is not itself permission for every use.

## Sources and previously verified snapshots

| Source | Publisher records | Previously verified SHA-256 | Disposition |
|---|---:|---|---|
| UCI SMS Spam Collection | 5,574 | `1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3` | Acquired; campaign review pending |
| UCI PhiUSIIL Phishing URL | 235,795 | `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a` | Acquired; feature review pending |

These hashes are historical evidence from earlier successful acquisitions; they must be reverified by the current workflow before being called current evidence.

## Implemented controls

- UCI HTTPS-only acquisition with bounded downloads and archive safety checks.
- Snapshot SHA-256, byte counts, manifests and provenance.
- Publisher labels preserved without claiming spam equals fraud or ham equals safe.
- Exact normalized SMS and registrable-domain split grouping.
- Fail-closed five-gate governance register.
- Deterministic SMS near-duplicate candidate generator; it does not adjudicate campaigns.
- PhiUSIIL feature inventory export and empty/disabled production URL-only allowlist.
- Blind review and approval templates.

## Security correction on the closure branch

The live workflow uploaded the entire `artifacts/phase2/` directory. Run 51984718885 produced artifact 17926037990 (32,657,496 bytes) with raw snapshots and audit outputs. The closure branch replaces this with a narrow sanitized artifact allowlist and adds a static regression-tested upload policy auditor.

This does **not** make the existing public-source deterministic `protected_test` partition confidential. Its split seed and algorithm are public and its source corpora are public. Historical artifact ACL/download access also remains unverified. See `protected_test/artifact_access_audit.md`.

## Current governance status

| Gate | Status |
|---|---|
| Independent human review | PENDING_EXTERNAL_REVIEW |
| Legal and terms approval | PENDING_LEGAL_APPROVAL |
| SMS campaign/near-duplicate review | PENDING_EXTERNAL_REVIEW |
| PhiUSIIL URL-only feature approval | PENDING_EXTERNAL_REVIEW |
| Protected-test custodian and access | PENDING_OWNER_AUTHORIZATION |

## Phase 2 decision

**PHASE2_NOT_ACCEPTED.** A green technical workflow cannot substitute for independent reviewers, authorized legal review, campaign adjudication, feature approval or an actual custodian. Phase 3 training remains unauthorized.
