# Phase 2 — Protected test-set governance policy

## Purpose

The protected test set is the final, independent estimate of generalization. It is not a development convenience and must not be used to choose features, models, thresholds, rules, prompts, preprocessing, calibration or release candidates.

## Separation of duties

- A dataset custodian controls access and holds the protected test manifest and raw records in restricted storage.
- Developers and model trainers receive train and validation data only.
- Test labels are held separately from test features until a formally approved evaluation run.
- Every access and evaluation is logged with user, purpose, commit, model artifact hash, evaluation code hash and timestamp.
- Test-set custodian must not tune the model in response to individual test failures.

## Construction

- Split by whole registrable domain for URL datasets and by whole campaign/template/near-duplicate cluster for messages.
- Hold out source families where an independent-source claim is required.
- Use a later observation window for temporal tests where reliable source-native timestamps exist.
- Do not use synthetic rows to claim real-world test performance.
- Keep a separate synthetic stress suite, clearly labelled, outside the independent test score.
- Remove any train/validation/test overlap detected by exact, normalized, near-duplicate, domain, campaign, template or source-family checks. Quarantine unresolved clusters.
- Preserve original source labels and normalized evaluation labels separately.

## Test access

No general browsing, ad hoc CSV inspection, training jobs, threshold sweeps or exploratory notebooks against the protected test set. The only permitted operation is a versioned evaluation command approved by the custodian. Evaluation output may include aggregate metrics and pre-approved error analysis; raw examples and labels remain restricted.

## Leakage or compromise response

If a protected row or label is viewed by a developer, enters training, is used for tuning, or is exposed in a public artifact:
1. mark the affected test version compromised;
2. stop reporting its metrics as independent;
3. record affected rows and access evidence;
4. construct a replacement test set from a later or independent source snapshot;
5. rerun leakage checks and obtain custodian sign-off.

## Release gate

A release report must cite the immutable test manifest SHA-256, evaluator version, model artifact SHA-256, code commit, source and time coverage, label policy, reviewer agreement, confidence intervals, class-wise and language-wise metrics, and known limitations. The test set is never silently refreshed under the same version.
