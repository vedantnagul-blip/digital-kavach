# Digital Kavach (Python)

**Digital Kavach** is an offline-first Python project for analysing suspicious messages, URLs, domains and UPI QR payloads. It combines explainable rules, URL/domain intelligence, a local SQLite store and optional locally trained ML models. It does not require a paid AI API or hosted inference service.

> **Safety notice:** Digital Kavach is an assistive screening tool, not a guarantee that a message or website is safe. Do not use it as the sole basis for financial, legal or law-enforcement decisions. Never share OTPs, PINs or passwords. Verify financial requests in the service's official app or using a trusted number.

## Release status — 24 December 2026

**Development / validation build — NOT CERTIFIED FOR PRODUCTION USE.**

- Main-branch CI at commit `a227ceec2824b216def045e0f15fde3b511452cc` passed on Windows and Ubuntu with Python 3.11 and 3.12 (GitHub Actions run [51622419638](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51622419638)).
- Independent human-reviewed English, Hindi, Marathi and Hinglish validation data has not been supplied and approved.
- Message-model metadata explicitly warns that most Indian-language examples are synthetic; its separate synthetic holdout is small and is not real-world validation.
- Windows backup/restore, SMTP delivery, dashboard and rollback acceptance must be executed on the deployment host.
- PR #1 is an old, divergent branch (151 commits behind main at the last repository audit) and must not be merged blindly. Its useful changes require selective reconciliation and fresh tests.
- No signed/published production release exists yet.

See [the release-readiness register](docs/RELEASE_READINESS.md) for evidence and acceptance gates. A green CI result proves only that the committed automated checks passed; it does not prove scam-detection accuracy or operational readiness.

## Current capabilities

- Message analysis with English, Hindi, Marathi and mixed-language indicators.
- 594 imported, explainable scam-pattern rules across 10 families, including regex, proximity, URL-domain, UPI and transaction-reference checks.
- URL/domain analysis, including URL structure and curated brand-domain references.
- Embedded-link analysis inside messages.
- UPI payment-intent parsing without opening submitted links.
- Offline threat-intelligence lookup and SQLite prediction logging.
- Explainable risk scores, matched evidence and recommended actions.
- Optional locally trained ML models; rule-based analysis remains available when model binaries are absent.

Unknown or malformed inputs must not be interpreted as proof of safety. A low risk score is not a certificate of legitimacy. Check the actual verdict and evidence in each JSON report.

## Requirements

- CI-verified compatibility: Python 3.11–3.13 on Ubuntu and Python 3.11–3.12 on Windows. Python 3.14+ and Windows/Python 3.13 are not yet verified.
- Windows PowerShell, macOS or Linux.
- Network access is not required for local scans. Optional dataset collection and intelligence updates require network access.

## Installation

### Windows PowerShell

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install --require-hashes --index-url https://pypi.org/simple -r requirements.lock
Copy-Item .env.example .env
python main.py status
```

### macOS / Linux

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
cp .env.example .env
python main.py status
```

## Run scans

The supported CLI interface is `scan --value ... --type ...`:

```bash
python main.py scan --type message --value "Your KYC will expire. Click the link and share your OTP."
python main.py scan --type url --value "https://example.com/login"
python main.py scan --type auto --value "Your account will be blocked. Verify now at https://example.com"
python main.py scan --type qr --value "upi://pay?pa=merchant@ybl&am=250&cu=INR"
python main.py batch --input data/synthetic/indian_holdout_eval.csv --column text --type message
python main.py status
```

Each scan prints JSON containing the verdict, risk score, confidence, matched evidence and recommended action. Scanning does not visit submitted URLs, follow redirects or perform DNS lookups.

## Streamlit web interface

A local browser-based scanner is available without replacing the Python detection engine:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install --require-hashes --index-url https://pypi.org/simple -r requirements.lock
streamlit run app.py
```

Open the local URL printed by Streamlit (normally `http://localhost:8501`). The UI supports auto, message, URL and QR scans, evidence reports, and local model/database status. It disables prediction-log writes for UI scans. See [the Streamlit UI guide](docs/STREAMLIT_UI.md).

## Algorithm and source-code audit

The source-backed algorithm audit documents what is implemented, what is conditional on local artifacts, and what is not implemented. Start with the [beginner-friendly audit summary](docs/ALGORITHM_AUDIT_SUMMARY.md), then review the [per-file algorithm inventory](docs/ALGORITHM_INVENTORY.md), [verified detection pipeline](docs/DETECTION_PIPELINE.md), [knowledge-base usage](docs/KNOWLEDGE_BASE_USAGE.md), [ML model inventory](docs/ML_MODEL_INVENTORY.md), and [algorithm gaps and recommendations](docs/ALGORITHM_GAPS_AND_RECOMMENDATIONS.md).

The audit baseline is `main` commit `e208071bdea3fdccc126dbd025a5c61b8f1d3115` (24 December 2026). It is a documentation/source-code audit, not a production certification. In particular, the tracked tree contains model metadata but no `.joblib` model binaries, and model inference on a clean clone is therefore conditional on locally provisioning the artifacts.

## Tests

Install development/test dependencies before running the test suite:

```powershell
python -m pip install --require-hashes --index-url https://pypi.org/simple -r requirements-dev.lock
python -m pytest -q tests
python scripts/audit_datasets.py
```

The current main-branch CI matrix covers Windows and Ubuntu with Python 3.11 and 3.12. See the [verified main-branch CI run](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51622419638).

## Training and data

```bash
python main.py collect
python main.py clean
python main.py train
python main.py evaluate
python main.py update
python main.py report
```

Review exact source terms and dataset licences before collecting, training on, or redistributing data. Public accessibility does not automatically grant commercial-use or redistribution rights.

### Train locally or with GitHub Actions

The training code uses local scikit-learn/LightGBM workflows, not paid AI APIs. The GitHub Actions workflow **Train offline Digital Kavach models** can run collection, training and evaluation on a temporary GitHub-hosted runner. Download its model/report artifact from the completed workflow run; artifacts expire according to the workflow's retention setting. Review collection and audit output before trusting any metric.

Model files under `models/saved/*.joblib` are intentionally not committed. Obtain trusted model artifacts from a controlled training run and verify their metadata and hashes before use. Never load model files supplied by an untrusted user.

### Model-metric limitations

Historical training reports are development diagnostics, not production accuracy claims. The committed message-model metadata records a small synthetic holdout (14 rows) with F1 0.80 and false-positive rate 0.20, and explicitly warns that most Indian-language examples are synthetic. Other historical reports use different splits and data snapshots and must not be compared as if they were one current benchmark. Hinglish coverage has been especially small.

The independent validation workflow in `data/validation/` is intentionally empty except for templates. Do not populate it with fabricated or synthetic examples and call them independent evidence. A qualifying corpus must have traceable public provenance, exact licence review, human labels, PII review, source/near-duplicate analysis, all four target languages in calibration and untouched test partitions, and documented reviewer sign-off.

## Project documentation

- [Supplied rules.json integration](docs/RULES_JSON_INTEGRATION.md) — imported rule inventory, compatibility, evidence scoring and limitations.
- [System documentation](docs/SYSTEM_DOCUMENTATION.md) — architecture, limitations and operating assumptions.
- [Phase 7 deployment runbook](docs/PHASE_7_DEPLOYMENT_RUNBOOK.md) — Windows operations, backup/restore, dashboard, SMTP and rollback procedures.
- [Phase 7 release-gate register](docs/PHASE_7_RELEASE_GATE_STATUS.md) — implemented tooling and outstanding acceptance evidence.
- [Phase 8 model improvement and evaluation](docs/PHASE_8_MODEL_IMPROVEMENT.md) — label semantics, grouped evaluation, provenance and data gates.
- [Release-readiness register](docs/RELEASE_READINESS.md) — current evidence-based release decision.

## Emergency reporting in India

If money has been lost to cyber fraud, contact your bank immediately and call **1930**. You can also report at [https://cybercrime.gov.in](https://cybercrime.gov.in).

## Prediction-log retention

Prediction logs contain verdicts, scores, evidence summaries and model versions, not raw submitted messages or URLs. They are stored locally in SQLite. Retention is operator-controlled; no rows are deleted automatically.

Preview records older than 90 days:

```powershell
python scripts/prune_prediction_logs.py --older-than-days 90
```

Delete only after reviewing the preview and backing up the database:

```powershell
python scripts/prune_prediction_logs.py --older-than-days 90 --apply
```

Choose a retention period that meets applicable legal, operational and incident-response requirements.

## Security and responsible use

- Never use Digital Kavach as the sole basis for financial or law-enforcement decisions.
- Treat submitted message text, URLs and QR payloads as untrusted input.
- Do not open suspicious links to test them.
- Keep local datasets, databases and model artifacts backed up and access-controlled.
- Do not commit secrets, personal messages or private datasets to Git.
- Use only trusted, hash-verified model artifacts.
- Keep administrative/training operations restricted to trusted local operators.

## Local operational health check

```powershell
python scripts/healthcheck.py
```

The read-only health check inspects SQLite integrity and required tables and reports model-artifact metadata presence. It does not deserialize joblib models or print submitted message/URL content. It is a local health check, not hosted monitoring or an authenticated remote service.
