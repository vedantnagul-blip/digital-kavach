# 00 - Phase execution summary

All figures below come from commands actually executed in this workspace on 2026-12-14.

| Phase | Status | Completed work | Files | Actual result | Issues / limitations |
|---|---|---|---|---|---|
| 1 Environment & setup | DONE | venv, requirements, config, logging, project skeleton | `requirements.txt`, `.env.example`, `.gitignore`, `config/`, all package dirs | Python 3.13.18; core deps installed; 0 files existed beforehand | No Flutter/Dart/Android SDK; no pre-existing project to audit or preserve |
| 2 Dataset research & registry | DONE | 12 sources verified against publisher pages | `datasets/registry.py`, `reports/02_dataset_comparison.md` | 12 registered sources with format, labels, licence, cadence, limitations | LegitPhish licence not fully verified; I4C portal unreachable |
| 3 Collection | DONE | 5 downloads + 5 feed collectors + 6 validations | `scripts/collect_data.py`, `threat_intelligence/*.py`, `reports/03_collection_report.md` | PhiUSIIL 15,376,007 B; SMS 203,415 B; PhishTank 8,068,981 B / 41,981 rows; OpenPhish 300; Tranco 1,000,000 | URLhaus disabled (HTTP 410); LegitPhish skipped (Cloudflare); I4C partial |
| 4 Cleaning & validation | DONE | normalise, dedupe, label checks, split prep | `scripts/clean_data.py`, `datasets/*.py`, `reports/04_cleaning_report.md` | PhiUSIIL 235,795 -> 233,324 (119 conflicting domain groups dropped); SMS 5,574 -> 5,159; PhishTank 41,981 -> 41,793 | Synthetic corpus duplicate-column bug found and fixed |
| 5 Indian knowledge base | DONE | 20 categories / 20 patterns / 16 shared indicators, en+hi+mr | `scripts/build_knowledge_base.py`, `knowledge_base/*.json`, `reports/05_scam_taxonomy.md` | 20 patterns, 18 curated official domains (15 with Tranco support), 152 synthetic train rows, 14 holdout rows | All example messages synthetic; no licensed real corpus |
| 6 URL & domain detection | DONE | URL features, brand/homoglyph/typosquat engine, safe guards | `features/`, `detection/url_detector.py`, `detection/domain_detector.py` | Lookalikes SUSPICIOUS; official/unknown/path-only SAFE; no page visits | Synthetic brand model is a weak auxiliary signal |
| 7 Message classification | DONE | behavioural pattern engine + TF-IDF pipelines | `detection/message_detector.py`, `detection/scam_patterns.py`, `features/text_features.py` | Negation-aware matching; legitimate-context guard; sender authenticity separated | Message model holdout FPR 0.20 on hard negatives |
| 8 ML training & evaluation | DONE | 3 tasks, 4+4+1 candidate models, grouped splits, external temporal eval | `models/training/train_all.py`, `scripts/train_models.py`, `reports/06`, `reports/07` | URL best hist_gradient_boosting F1=0.9889 FPR=0.0034; message best tfidf_word_linear_svm; recent PhishTank recall 0.9798 | **URL model flags 97.42% of bare Tranco URLs** — distribution shift; mitigated and documented |
| 9 Risk scoring & DB | DONE | explainable 4-dimension engine, 12 SQLite tables, provenance | `detection/risk_engine.py`, `database/*.py`, `scripts/update_intelligence.py`, `reports/10` | DB 48,336,896 bytes built in 3.4s; 42,093 indicators | Initial per-row ORM load was too slow; replaced with build-new-then-swap |
| 10 Automation & testing | DONE | CLI, safe updates, 69 tests, offline checks | `main.py`, `scripts/*.py`, `tests/*.py`, `reports/11` | pytest exit=0; end-to-end 36 cases FP=0/21 FN=0/15 | 4 test failures found during development and fixed |
| 11 Reports & docs | DONE | 12 reports + README + this summary | `reports/*.md`, `README.md` | 13 markdown reports | Numbers are from executed operations only |

## Approval gates

No major architectural change was made beyond the structure specified in the brief, so no approval gate was triggered. The one notable engineering change — replacing an in-place SQLite update with a build-new-then-atomically-swap strategy — was required for correctness (previous DB must survive a failed update) and does not change the public module layout or API.

## Phase-order reconciliation (disclosed deviation)

The brief requires phases 1-11 in exact order. During development the risk engine and SQLite layer (nominally Phase 9) were scaffolded early, before the actual Phase 8 training run, so that detectors could be smoke-tested end to end. **Phase 8 was then executed in full** (all three models trained, compared, evaluated and saved), and Phase 9 was subsequently re-verified: the risk engine was re-run against the real trained artifacts and the database was rebuilt from the executed outputs. Consequently no result in these reports depends on an untrained model, but the *implementation order* did deviate from the requested phase order and is recorded here rather than hidden.

## Errors encountered and resolved

- Empty workspace / no Flutter project (scope changed to standalone Python).
- LegitPhish download blocked by Cloudflare; recorded as skipped, no fabricated rows.
- I4C portal SSL failure; advisory references curated by hand with attribution.
- Duplicate `label` column in synthetic cleaning step -> 0 rows; fixed.
- Brand token inside hyphenated labels not detected; fixed.
- Negation guard suppressing the following clause in Marathi; fixed.
- ML score leaking into the message dimension for URL inputs; fixed.
- Doubled legitimate-context safety credit; fixed.
- SQLite write lock held by a stray process + slow per-row ORM inserts; replaced with staged bulk build.
