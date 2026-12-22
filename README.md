# Digital Kavach (Python)

**Digital Kavach** is an offline-first Python project for analysing suspicious messages, URLs, domains and UPI QR payloads, with an India-focused scam knowledge base and local SQLite threat-intelligence store.

It combines explainable behavioural rules, URL/domain intelligence and optional locally stored ML models. It does not require a paid AI API or cloud inference service.

> **Important:** A SAFE result is not a guarantee that a message or website is legitimate. Never share OTPs, PINs or passwords. Verify financial requests using the official app or a trusted number.

## Current capabilities
- Message analysis for English, Hindi, Marathi and mixed-language indicators.
- URL and domain analysis, including brand impersonation and URL structure.
- Embedded-link analysis inside messages.
- UPI payment-intent parsing without opening links.
- Offline threat-intelligence lookup and SQLite prediction logging.
- Explainable SCAM / SUSPICIOUS / SAFE verdicts.
- Optional locally trained ML models; rule-based analysis remains available when models are absent.

## Requirements
- Python 3.11 or newer.
- Windows PowerShell, macOS or Linux.
- Internet is not required for local scanning. It is required only for optional dataset collection and intelligence updates.

## Installation

### Windows PowerShell
```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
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

Each scan prints a JSON report containing the verdict, risk score, confidence, matched evidence and recommended action. Scanning does not visit submitted URLs, follow redirects or perform DNS lookups.

## Tests
```bash
pytest -q
```
The repository includes unit and end-to-end evaluation cases. The latest Phase 6 GitHub Actions run passed on Windows and Ubuntu with Python 3.11 and 3.12: **192 passed, 10 skipped, 0 failed in each environment**. The dataset audit also passed. The skipped tests require local trained-model/data/database artifacts that are not included in a clean checkout. See [the Phase 6 CI run](https://github.com/vedantnagul-blip/digital-kavach/actions/runs/51133183135).

## Training and data
```bash
python main.py collect
python main.py clean
python main.py train
python main.py evaluate
python main.py update
python main.py report
```
Review source terms and dataset licences before collecting, training on, or redistributing data. Public accessibility does not automatically grant commercial-use or redistribution rights.

### Train from GitHub Actions (no local clone required)
1. Open the repository's **Actions** tab.
2. Select **Train offline Digital Kavach models**.
3. Select **Run workflow**, choose `all` (or one model), and run it.
4. When it completes, download the `digital-kavach-models-*` artifact. It contains the trained model files, metadata and evaluation reports; raw source archives are not uploaded.

This workflow uses the project's local scikit-learn/LightGBM training code, not a paid AI API. It downloads public datasets and runs training on a temporary GitHub-hosted runner. Artifacts are retained for 14 days. Check the run's collection and audit output before trusting any model metrics.

Synthetic examples are useful for development and hard-negative tests, but are not representative evidence of real-world scam prevalence. Never present synthetic-only metrics as deployed real-world accuracy. Review model metadata and reports alongside every metric.

## Project documentation
See [System documentation](docs/SYSTEM_DOCUMENTATION.md) for architecture, limitations, safe operating assumptions and the production-readiness roadmap.

## Emergency reporting in India
If money has been lost to cyber fraud, contact your bank immediately and call **1930**. You can also report at [https://cybercrime.gov.in](https://cybercrime.gov.in).

## Security and responsible use
- Never use Digital Kavach as the sole basis for financial or law-enforcement decisions.
- Treat submitted message text, URLs and QR payloads as untrusted input.
- Do not open suspicious links to test them.
- Keep local datasets, databases and model artifacts backed up and access-controlled.
- Do not commit secrets, personal messages or private datasets to Git.
