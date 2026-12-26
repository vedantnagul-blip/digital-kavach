# Digital Kavach — Architecture decision records

**Decision baseline:** current `main` commit `cdeb19c657b1f42ced09d609526edcf327006e3f`  
**Status:** Phase 1 architecture decisions; implementation changes require their own reviewed phase.

## ADR-001 — Retain an offline-first modular monolith

- **Status:** ACCEPTED
- **Context:** The current Python repository already separates detection, features, datasets, threat intelligence, models, database, scripts, CLI and Streamlit. The user requires local/offline analysis and does not want mandatory paid or cloud AI inference.
- **Decision:** Keep one deployable Python modular monolith. Define explicit package contracts and dependency direction before considering service extraction.
- **Alternatives considered:** Microservices; Flutter/mobile rewrite; cloud-first inference service.
- **Consequences:** Simpler local deployment and offline operation; internal boundaries must be enforced through tests and import review. Scaling bottlenecks are measured before splitting services.
- **Constraints:** No mandatory network access for core scan; no paid API key; no submitted URL auto-fetch; optional enrichment stays isolated and explicitly enabled.

## ADR-002 — Separate deterministic evidence, ML inference, aggregation and verdict policy

- **Status:** ACCEPTED
- **Context:** Rule detectors and optional specialist models produce different kinds of evidence. Numeric model scores are not equivalent to calibrated fraud probabilities. The confirmed failure-to-zero issue makes a plain float contract unsafe.
- **Decision:** Maintain distinct layers: input validation, specialist detection, typed inference outcomes, normalized evidence, aggregation/scoring, verdict policy and explanation. Model unavailable/failed/invalid output must never be converted to a benign score.
- **Alternatives considered:** One combined classifier; silent model fallback to zero; direct verdict emission from individual models.
- **Consequences:** More explicit contracts and migration work; failures become observable and testable; rules-only mode remains possible without pretending ML is ready.
- **Required follow-up:** Phase 3 owns typed inference implementation; Phase 6 owns the full versioned verdict and evidence contract.

## ADR-003 — Treat model artifacts as trusted executable supply-chain inputs

- **Status:** ACCEPTED
- **Context:** Joblib/pickle deserialization can execute code. Metadata files do not prove artifact presence, integrity, schema compatibility or safe provenance.
- **Decision:** Never deserialize arbitrary user-supplied artifacts. Model loading is restricted to controlled local training/release outputs with verified hashes and compatible metadata. Routine unauthenticated health endpoints do not deserialize artifacts.
- **Alternatives considered:** Load any path found under a configurable directory; trust metadata-only readiness; load artifacts during every liveness check.
- **Consequences:** Separate liveness/readiness states; explicit artifact provenance and controlled loading; operator baseline must inventory local files without loading them.
- **Required follow-up:** Phase 3/7 define and test the trusted artifact lifecycle.

## ADR-004 — Treat data provenance and licence as first-class training gates

- **Status:** ACCEPTED
- **Context:** A registry entry or public URL does not prove acquisition, redistribution rights, row lineage or label validity. Synthetic samples do not establish real-world performance.
- **Decision:** Dataset acquisition and model training require source-specific legal/usage approval, immutable snapshots and hashes, provenance at row level, duplicate/conflict handling, leakage-resistant splits and a protected independent evaluation set.
- **Alternatives considered:** Download every public source; infer licence from public availability; use synthetic holdout as deployed-accuracy evidence.
- **Consequences:** Some sources remain disabled or excluded; dataset coverage claims are conservative; Phase 2 cannot start until Phase 1 is accepted.
- **Required follow-up:** Phase 2 owns acquisition governance and dataset validation.

## ADR-005 — Make capability and uncertainty explicit

- **Status:** ACCEPTED
- **Context:** URL, message, brand and category capabilities differ in maturity. A missing artifact or unsupported modality must not imply SAFE.
- **Decision:** Each capability reports implemented/partial/unsupported state and evidence limitations. Service health, rule-engine readiness and per-model readiness are separate.
- **Alternatives considered:** One global “AI ready” flag; infer capability from dependency presence or metadata.
- **Consequences:** UI/CLI may need richer states; users see what was actually analyzed and what was not.
- **Required follow-up:** Phase 4/5 define detector capabilities; Phase 6 defines verdict mapping; Phase 7 validates operations.
