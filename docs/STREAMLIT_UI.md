# Streamlit scanner UI

The Streamlit interface is a local front end for the existing Digital Kavach `RiskEngine`. It does not implement a second detector or change the CLI.

## Start on Windows PowerShell

From the repository root:

```powershell
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
streamlit run app.py
```

Streamlit prints a local address (normally `http://localhost:8501`). Open it in your browser. Stop the server with Ctrl+C in the terminal.

## Privacy and safety

- The UI constructs `RiskEngine(log_predictions=False)`, so scans made through this interface do not write prediction-log rows.
- Scan input stays in Streamlit session state only for displaying the latest result. Do not paste passwords, OTPs, PINs or other secrets.
- The detector analyses submitted URLs locally and does not open them.
- The system status view reads metadata and database counts; it does not deserialize model files.
- A SAFE verdict is not a guarantee. Use official channels to verify requests.

## Scope

The interface exposes the existing `auto`, `message`, `url` and `qr` engine modes. Model availability depends on trusted local artifacts under `models/saved/`. If no model artifacts are present, the rule and knowledge-base engine remains available.
