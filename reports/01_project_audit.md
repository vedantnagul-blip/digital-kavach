# 01 - Project audit report

Generated: 2026-12-14T20:44:48+00:00

## Starting state (verified before any modification)

- `/home/user` was **empty**: 0 files, no Git repository, no `pubspec.yaml`, no `.dart` files anywhere on the filesystem.
- No Flutter SDK, no Dart SDK, no Android SDK, no Gradle. Java, Python 3.13, Node and Git were available.
- There was therefore **no existing Flutter project, detection engine, Hive database, scam rules, ML integration or test suite to inspect or preserve**.
- Consequence: nothing was renamed, deleted or replaced. This Python project was created from scratch as specified in the current brief.

## Current project (built in this session)

- Python modules: 52
- Structure: `datasets/`, `threat_intelligence/`, `detection/`, `features/`, `models/{training,evaluation,saved}`, `knowledge_base/`, `database/`, `tests/`, `scripts/`, `config/`, `data/`, `reports/`.
- Storage: SQLite via SQLAlchemy (12 tables), modular connection layer.
- Database row counts at report time: {"datasets": 5, "dataset_records": 5000, "threat_indicators": 42091, "verified_domains": 18, "phishing_urls": 41793, "malware_urls": 0, "brand_domains": 18, "scam_patterns": 20, "scam_messages": 152, "model_versions": 3, "prediction_logs": 0, "update_history": 4}

## Toolchain

- Python 3.13.18, virtual environment `.venv/`, pinned-by-range `requirements.txt`.
- pandas, numpy, scikit-learn, lightgbm, joblib, pydantic, SQLAlchemy, tldextract, dnspython, beautifulsoup4, matplotlib, seaborn, pytest, imbalanced-learn.

## Design decisions forced by evidence

- PhiUSIIL's `URLSimilarityIndex` is exactly 100 for **all** 134,850 legitimate rows and `IsHTTPS` is 1 for **all** of them (measured locally). Both, and all HTML/page-derived columns, were excluded from ML features.
- `is_https` / `has_www` are also excluded from the model because they encode collection format, not maliciousness.
- Verified phishing, malware, unverified suspicious, popularity and government advisory records are stored in separate categories.

## What was NOT built

- No Flutter / Dart / Android / iOS / web application code (explicitly out of scope).
- No live scam-message corpus in Hindi/Marathi was obtainable with a verified licence; synthetic examples are clearly marked.
- No real QR-code image dataset; QR payloads (URLs and UPI deep links) are analysed as text.
