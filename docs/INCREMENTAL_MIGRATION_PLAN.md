# Digital Kavach — Incremental architecture migration plan

**Baseline:** `main` at `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**Policy:** Preserve the working Python CLI, Streamlit UI, offline rule engine, local threat index and existing data. No big-bang rewrite.

## Dependency order and phase ownership

| Sequence | Workstream | Owner phase | Exit evidence | Safety constraints |
|---|---|---|---|---|
| 0 | Close repository/architecture audit and obtain canonical requirement inputs | Phase 1 | Accepted Phase 1 report, reviewed import graph, local Windows baseline, canonical DK register and dimension catalogue | No dataset acquisition, model training or runtime redesign |
| 1 | Dataset source research, legal/usage review, immutable manifests and quality controls | Phase 2 | Approved source catalogue, hashes, provenance, row lineage, leakage audit, protected holdout approval | Do not overwrite raw data; uncertain licences remain disabled |
| 2 | Typed model inference contract and reproducible artifact lifecycle | Phase 3 | Typed SUCCESS/UNAVAILABLE/INCOMPATIBLE/INVALID_OUTPUT/FAILED outcomes, model cards, hashes, schema tests | No failure-to-zero; no untrusted pickle/joblib loading |
| 3 | Indian scam taxonomy and language coverage evidence | Phase 4 | Category definitions, source citations, hard negatives, per-language regression suite | Do not claim exhaustive crime coverage |
| 4 | Common specialist detector protocol and modality capability declarations | Phase 5 | URL/message/brand/category and supported modality interfaces, bounded parsers and explicit unsupported outcomes | Never execute attachments/APKs; no automatic URL fetching |
| 5 | Versioned evidence schema, aggregation, scoring and verdict state machine | Phase 6 | Deterministic explanations, independent evidence provenance, end-to-end serialization tests | No silent SAFE fallback; avoid double-counting correlated evidence |
| 6 | Functional, adversarial, ML, security, privacy and regression validation | Phase 7 | Reproducible evaluation report and per-language/category metrics; security test evidence | No accuracy claims from synthetic-only holdouts |
| 7 | Performance, reliability, backup/restore and Windows deployment hardening | Phase 8 | P50/P95/P99, memory/CPU, operational drills, restore/rollback evidence | No production deployment without approval |
| 8 | Independent final audit and explicit release decision | Phase 9 | One of PRODUCTION READY / CONDITIONALLY READY / NOT PRODUCTION READY with traceable evidence | No merge/release/deploy without owner approval |

## Cross-cutting migration rules

1. Keep public CLI commands compatible or provide a documented migration and regression coverage.
2. Preserve the shared Python engine; UI code must not implement duplicate detection logic.
3. Make optional model/enrichment failures explicit; deterministic rules remain a supported mode.
4. Use adapters at package boundaries rather than circular imports.
5. Introduce schema/version changes with compatibility tests and database migration/rollback evidence.
6. Keep raw datasets immutable; generated/processed data must be reproducible from approved inputs.
7. Add tests before changing risk scoring or verdict semantics.
8. Record every change with source SHA, test command, test result and limitations.
9. Measure before optimizing; do not split into services based on assumptions.
10. Each phase has a written acceptance gate; a green unit-test suite alone does not imply production readiness.

## Current high-risk migration dependencies

- Inference failure semantics must be fixed before model outputs can be trusted.
- Verdict state semantics depend on typed evidence and supported-capability reporting.
- Model readiness depends on artifact provenance, hash and schema policy.
- Dataset metrics depend on independently reviewed data and leakage controls.
- Windows operational readiness depends on a real operator-machine run, not Linux CI.
