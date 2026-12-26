# Protected-test artifact threat model

## Assets

- Raw UCI archives and extracted source records.
- Publisher labels and derived split assignments.
- Row-level provenance and source row hashes.
- Blind review excerpts and candidate reports.
- Access and custody approval records.

## Threat actors and paths

- Any repository reader able to access workflow artifacts.
- Pull-request and fork-triggered workflow contexts.
- Workflow logs, artifacts, caches and test outputs.
- Public repository source code and public publisher downloads.
- Reproduction of deterministic split assignments from public code.

## Confirmed design exposure

The workflow uploaded the complete `artifacts/phase2/` directory. Run 51984718885 created artifact 17926037990 (32,657,496 bytes), with a 30-day expiry. The upload path included raw archives and generated audit material.

The public repository also contains the deterministic split seed/algorithm, while source datasets are public. The derived protected-test partition can therefore be reconstructed even after raw artifact publication is stopped.

## Required target architecture

A genuinely protected evaluation set must not be a deterministic partition of a public corpus using a public seed. It requires a separate, non-public dataset or a custodian-controlled secret partitioning/evaluation service, with approved identity-based access, immutable access logs, no PR/fork access, no raw output, and revocation procedures.

## Current decision

Confidentiality is **BLOCKED / NOT DEMONSTRATED**. Do not use the current `protected_test` partition as a confidential holdout or make claims that it has been protected from project contributors.
