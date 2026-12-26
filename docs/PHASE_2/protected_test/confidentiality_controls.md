# Protected-test confidentiality controls

## Controls implemented on the reconciliation branch

- Workflow upload path is narrowed to an exact sanitized allowlist.
- Raw archives, row-level provenance, reviewer excerpts and split manifests are not published as workflow artifacts.
- A static workflow policy auditor and regression tests are added.
- Security report explicitly distinguishes safe future publication from actual protected-test confidentiality.

## Controls not established

- Historical artifact ACL and download-log review.
- Artifact revocation/deletion decision by an authorized repository/security administrator.
- Named custodian appointment and acceptance.
- Approved identity-based access policy and access log.
- A non-public evaluation set that cannot be reconstructed from public data/code.

The present public-corpus deterministic split is not a confidential protected test set. The governance gate remains blocked until a genuinely isolated evaluation design and custodian authorization exist.
