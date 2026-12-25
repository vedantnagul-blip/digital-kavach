# Digital Kavach — Four-Model Architecture

## Contract

Digital Kavach has four independent specialist models and one separate final
Evidence Aggregation Engine. The models must not be merged.

1. **URL model** — phishing-like URL classification from URL-string and
   knowledge-base domain features.
2. **Message model** — scam-like message classification from word/character
   TF-IDF plus structured knowledge-base features.
3. **Brand model** — brand impersonation/lookalike detection. The current model
   is an auxiliary signal trained on synthetic lookalike examples and curated
   official-domain references; it is not proof of a live malicious domain.
4. **Category model** — descriptive scam-category classification using
   taxonomy-backed labels. A category prediction is never a fraud verdict.

The Evidence Aggregation Engine combines deterministic detector signals and
specialist outputs. It does not add a model score a second time when the
corresponding detector has already emitted a bounded signal.

## Knowledge-base use

| Source | URL model | Message model | Brand model | Category model | Runtime rules |
|---|---|---|---|---|---|
| `indian_scam_patterns.json` | — | Indicator/pattern features | — | Pattern features | Message pattern engine |
| `brand_domains.json` | Reviewed domain/brand features | Brand-related pattern context | Curated official references and synthetic lookalikes | — | Brand/domain detector |
| `verified_domains.json` | Reviewed trusted-domain feature | — | — | — | Trusted-domain intelligence |
| `scam_taxonomy.json` | — | Category-token features | — | Allowed category vocabulary/features | Category labels and explanations |
| Existing labelled URL/message datasets | URL supervised training | Message supervised training | — | Category training only when explicit labels exist | — |

All feature definitions are computed offline. The message pipeline serializes
its fitted knowledge-base feature transformer with the model, so training and
inference use the same KB snapshot. Retrain after updating the knowledge base.

Only records explicitly marked as curated/reviewed official references are
used as legitimate brand-domain examples. Candidate/unreviewed brand records
must not be treated as verified negatives.

## Label and evaluation safeguards

- A taxonomy is a vocabulary, not a labelled dataset.
- A rule match is not automatically a positive training label.
- An unlisted domain is not automatically malicious.
- HTTPS is not a trust verdict.
- Synthetic `.example` domains are not live malicious URLs.
- Pattern/template families must not cross category train/test partitions.
- If there are not enough independent labelled category families, category
  training reports `skipped` or `evaluated_not_promoted`; it does not invent
  labels or promote an unevaluated model.

## Commands

```powershell
python main.py train
python main.py train --task url
python main.py train --task message
python main.py train --task brand
python main.py train --task category
python main.py status
```

The training run writes:

- `data/reports/training_summary.json`
- `data/reports/unified_training_report.json`
- `data/reports/unified_training_report.md`

The report inventories knowledge-base files and hashes, records each model
task's status, and distinguishes trained, skipped, failed, and not-promoted
models.

## Production acceptance

The architecture is implemented in code, but production readiness is not
established by code changes alone. Before deployment, run the full test suite,
train on the local datasets, inspect the generated report, review category
coverage, verify model artifacts and feature-schema compatibility, and
evaluate on independently collected and human-reviewed Indian scam and
legitimate traffic. Never advertise synthetic-only category/brand metrics as
real-world accuracy.
