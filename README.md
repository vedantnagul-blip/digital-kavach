# Digital Kavach — Python-based AI Scam Detection & Intelligence System

An **offline-first, explainable** scam-detection system for Indian phishing, fake
domains and fraud messages (English / Hindi / Marathi). Standalone Python —
**no Flutter, Dart, Android, iOS or web code**.

> Verdicts are `SAFE` / `SUSPICIOUS` / `SCAM`. A model output is a bounded
> *signal*, never a guaranteed probability of fraud. An unknown domain is not
> automatically phishing; HTTPS is not proof of safety; HTTP alone is not proof
> of fraud.

---

## 1. Quickstart

```bash
cd digital_kavach_python
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt        # Python 3.11+ (tested on 3.13)

python scripts/build_knowledge_base.py           # 20 categories / 20 patterns / en-hi-mr
python scripts/collect_data.py                  # download authorised public sources
python scripts/clean_data.py                    # normalise, dedupe, validate
python scripts/train_models.py all              # train + compare 3 models
python scripts/update_intelligence.py --version 20261214.6   # build offline SQLite DB
python scripts/evaluate_models.py               # metrics, confusion matrices, FP/FN
python scripts/generate_reports.py              # 12 documentation reports
python -m pytest tests/ -q
```

**Scan something (fully offline):**

```bash
python main.py scan --type message --value "Your OTP is 482913. Never share this code."
python main.py scan --type url --value "https://sb1.example/verify"
python main.py scan --type qr  --value "upi://pay?pa=shop@ybl&am=500"
python main.py batch --input data/synthetic/indian_holdout_eval.csv --column text
python main.py status
```

`main.py` also exposes `collect | clean | train | evaluate | update | report`
as subcommands that delegate to `scripts/`.

---

## 2. What is actually in the box

| Layer | Modules |
|---|---|
| Source registry | `datasets/registry.py` (12 sources, verified metadata, licences) |
| Collection | `datasets/downloaders.py`, `threat_intelligence/{phishtank,urlhaus,openphish,tranco,i4c_research}.py` |
| Cleaning | `datasets/{validators,preprocessing,deduplication}.py`, `scripts/clean_data.py` |
| Features | `features/{url_features,domain_features,text_features}.py` |
| Detection | `detection/{url_detector,domain_detector,message_detector,brand_impersonation,scam_patterns,risk_engine}.py` |
| Knowledge base | `knowledge_base/{scam_taxonomy,indian_scam_patterns,brand_domains,verified_domains}.json` |
| ML | `models/training/train_all.py`, `models/evaluation/metrics.py`, `models/prediction.py`, `models/saved/*.joblib` |
| Storage | `database/{models,connection,repository}.py` — SQLite via SQLAlchemy, 12 tables |
| Automation | `scripts/*.py`, `main.py`, `config/settings.py`, `.env.example` |
| Tests | `tests/` — 73 passing tests |

---

## 3. Evidence is kept separate

| Class | Meaning |
|---|---|
| `verified_phishing` | PhishTank community-verified, currently online |
| `malware_urls` | URLhaus malware distribution (empty here: no Auth-Key) |
| `suspicious_unverified` | OpenPhish automated feed — never a confirmed scam |
| `popularity_baseline` | Tranco rank — popularity, **not** safety |
| `government_advisory` | I4C / CERT-In narrative references, not labelled records |

Four independent risk dimensions are returned with every verdict:
`message_content_risk`, `domain_reputation_risk`, `sender_authenticity`
(informational, never scored as content), and `verified_threat_intelligence`.

A pattern fires only on **≥2 behavioural indicators in ≥2 distinct groups**
plus its required groups. Single words such as `bank`, `KYC`, `OTP`, `payment`,
`urgent` can never produce a SCAM verdict. Negated warnings ("do not share your
OTP") are recognised as safety language.

---

## 4. Executed results (2026-12-14)

| Item | Result |
|---|---|
| PhiUSIIL | 235,795 rows downloaded → 233,324 after dedup / 119 conflicting-domain groups removed |
| UCI SMS Spam | 5,574 → 5,159 unique messages |
| PhishTank | 41,981 → 41,793 verified online phishing URLs |
| OpenPhish | 300 URLs, stored as **unverified** (non-commercial research use) |
| Tranco | 1,000,000 ranked domains (list dated 2026-12-13) |
| URLhaus | 0 records — disabled, keyless downloads return HTTP 410 |
| LegitPhish | metadata verified, CSV **not** downloaded (Cloudflare challenge) |
| Best URL model | HistGradientBoosting: F1 0.9889, FPR 0.0034 (domain-grouped test) |
| Best message model | TF-IDF + LinearSVC: holdout FPR 0.20 (hard negatives) |
| Recent PhishTank recall | 0.9798 on 4,000 recent URLs (2026-02 → 2026-12) |
| ⚠ Tranco control | URL model flags **97.42%** of bare legitimate homepage URLs — distribution-shift failure, mitigated and documented |
| End-to-end system | 36 synthetic cases: **0/21 false positives, 0/15 false negatives** |
| Tests | **73 passed** |
| Database | 12 tables, 42,091 threat indicators, 41,793 verified phishing URLs |

Full details: `reports/01..12_*.md` and `data/reports/*.json`.

---

## 5. Configuration

Copy `.env.example` → `.env`. No credential is needed for offline scanning.

| Variable | Purpose |
|---|---|
| `PHISHTANK_APP_KEY` | Optional; raises feed rate limit |
| `URLHAUS_AUTH_KEY` | Optional; enables the disabled malware feed |
| `OPENPHISH_ALLOW_NONCOMMERCIAL_USE` | `1` only for genuine non-commercial research |
| `DK_DB_PATH`, `DK_HTTP_TIMEOUT`, `DK_HTTP_RETRIES`, `DK_MAX_DOWNLOAD_MB`, `DK_LOG_LEVEL` | Local behaviour |

**Never commit `.env`.** Prediction logs store verdicts and indicator IDs only —
never raw user message text. Downloads enforce a retry limit, timeout and a hard
size cap; no authentication or rate limit is bypassed.

---

## 6. Safe offline updates

`scripts/update_intelligence.py` validates every source (schema, labels, category
separation, hashes, KB integrity), rejects stale versions, builds a **complete
new database in a staging area**, verifies it, and only then copies it over the
live DB. On any failure the previous working database is untouched. Scanning
never requires internet access.

---

## 7. Known limitations (read before deploying)

- **No licensed real Indian scam-message corpus.** Hindi/Marathi training and
  evaluation data are synthetic and template-limited; do not use the reported
  numbers as real-world accuracy.
- The URL model is badly miscalibrated on legitimate-looking bare/structured
  URLs (see report 07/08). The risk engine suppresses its signal on bare
  homepages and popular domains and bounds ML evidence.
- No real QR-image dataset; QR payloads are analysed as text only.
- No audio/video deepfake analysis — only textual request patterns.
- Official-domain register is curated, not independently certified.
- No signed update bundles yet.

See `reports/12_known_limitations.md` for the full list and prioritised next steps.

---

## 8. Licences and attribution

- PhiUSIIL — UCI dataset 967, **CC BY 4.0**; Prasad & Chandra (2024), doi:10.1016/j.cose.2023.103545.
- UCI SMS Spam Collection — dataset 228, **CC BY 4.0**; Almeida & Hidalgo (2011), doi:10.24432/C5CC84.
- Tranco — NDSS 2019 paper; mixed input licences including CC BY-NC 4.0; confirm before commercial redistribution.
- PhishTank / OpenPhish / URLhaus — each has its own terms; see `reports/02_dataset_comparison.md`.
- I4C / CERT-In / CyberDost — attributed public advisories, not redistributable datasets.

Synthetic examples are project-authored and are always labelled as synthetic.
