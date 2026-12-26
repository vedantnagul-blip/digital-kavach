> **Tracked-tree clarification (Phase 1 audit, 2026-12-26):** The table below documents expected or previously generated local data artifacts; it is not a statement that those files are currently committed or present in every checkout. At audited `main` SHA `cdeb19c657b1f42ced09d609526edcf327006e3f`, `data/raw/`, `data/processed/` and `data/external/` contain only `.gitkeep` placeholders. The tracked repository contains three synthetic Indian message CSVs under `data/synthetic/` and validation templates under `data/validation/`. Local ignored files may differ and require the operator's Windows baseline. No dataset acquisition or regeneration is performed by this clarification.

# Data directory

| Path | Contents |
|---|---|
| `raw/*.zip` | **Unmodified** downloaded source archives (PhiUSIIL, UCI SMS Spam Collection, Tranco). |
| `raw/phishtank_online_valid.csv`, `raw/openphish_feed.txt` | Public threat-feed snapshots collected on 2026-12-14. |
| `raw/*.html`, `raw/readme` | Saved government advisory page and UCI dataset readme. |
| `processed/url_dataset.csv` | Deduplicated PhiUSIIL URLs plus disjoint Tranco popularity controls; Tranco is not verified safe ground truth. |
| `processed/*.csv` | Cleaned feeds, messages, popularity baseline, holdout sets, test predictions. |
| `processed/digital_kavach.db` | Generated SQLite database (rebuild with `scripts/update_intelligence.py`). |
| `synthetic/*.csv` | Clearly-labelled synthetic en/hi/mr/hi-en messages, including 60 safe financial hard negatives and 20 Hinglish scam examples; the separate holdout adds 8 Hinglish scam/safe examples. |
| `reports/*.json` | Machine-readable execution results. |

## Dataset quality audit

Run `python scripts/audit_datasets.py` to audit committed synthetic message CSVs and available processed URL/message training CSVs. The command reports row counts, label/language balance, pattern-family sizes, missing/invalid labels, exact duplicate rows, conflicting exact-text labels, exact train/holdout overlap, and the source registry's licence/usage metadata. It writes `data/reports/dataset_audit.json`. A clean audit is not proof of representative data: the Indian-language corpus and financial hard negatives are synthetic, and semantic/paraphrase leakage requires separate review. URL training uses disjoint Tranco train/validation/holdout controls to expose false positives on popular-looking domains; Tranco is not a verified safe list.

## Regenerable files

These are deliberately **not** kept in the snapshot; each script recreates them
offline from the immutable source ZIPs, so raw sources stay unchanged:

| File | Recreate with |
|---|---|
| `raw/PhiUSIIL_Phishing_URL_Dataset.csv` | `python scripts/clean_data.py` (or `collect_data.py`) |
| `raw/top-1m.csv` | `python scripts/clean_data.py` (or `collect_data.py`) |
| `processed/url_features.npz` | `python scripts/train_models.py all` |
| `processed/url_test_predictions.csv` | `python scripts/train_models.py all` |
| `processed/digital_kavach.db` | `python scripts/update_intelligence.py --version YYYYMMDD.N` |
| `models/saved/*.joblib` | `python scripts/train_models.py all` |

`ThreatIndex` and `tranco.load_ranks()` fall back to the processed top-100k
popularity baseline when `raw/top-1m.csv` is absent, so **offline scanning works
immediately without regenerating anything**.

No API keys, passwords or private user data are stored here.
