# Digital Kavach — Verified Detection Pipeline

**Baseline:** `main` commit `e208071bdea3fdccc126dbd025a5c61b8f1d3115`.

This document describes the call flow implemented in source code. It does not imply that optional ML artifacts or a populated local threat database are present on every installation.

## 1. High-level architecture

```mermaid
flowchart TD
    U[User input] --> I{Input entry point}
    I --> CLI[CLI: main.py]
    I --> UI[Streamlit: app.py]
    CLI --> RE[RiskEngine.scan]
    UI --> VAL[scan_input validation]
    VAL --> RE
    RE --> T{Requested / inferred type}
    T -->|URL| UD[URLDetector.analyse]
    T -->|Message| MD[MessageDetector.analyse]
    T -->|QR| QR{QR payload}
    T -->|Auto| AUTO{URL / UPI / message?}
    QR -->|upi://| UPI[analyse_upi_uri]
    QR -->|URL| UD
    QR -->|plain text| MD
    AUTO -->|URL| UD
    AUTO -->|UPI| UPI
    AUTO -->|other text| MD
    MD --> SP[ScamPatternEngine]
    SP --> TF[Text indicators + patterns + imported rules]
    MD --> EXT[Extract embedded URLs, max 20]
    EXT --> UD
    MD --> MML{Message model artifact available?}
    MML -->|Yes| MLP[Local text-model score]
    MML -->|No| MLR[Rules-only message path]
    UD --> TI[Local ThreatIndex exact lookup]
    UD --> DD[DomainDetector]
    DD --> BI[Brand impersonation + domain heuristics]
    UD --> UF[URL structural features]
    UD --> UML{URL model artifact available?}
    UML -->|Yes| UMP[Local URL-model score with applicability guards]
    UML -->|No| UMR[Rules / intelligence only]
    TI --> SIG[Detection signals]
    BI --> SIG
    UF --> SIG
    UMP --> SIG
    MLP --> SIG
    TF --> SIG
    EXT --> SIG
    UPI --> SIG
    SIG --> AGG[RiskEngine signal aggregation]
    AGG --> VER[Thresholds + corroboration floors]
    VER --> OUT[RiskResult: verdict, score, confidence indicator, evidence, action]
    OUT --> UIRES[CLI JSON / Streamlit rendering]
    OUT --> LOG{Prediction logging enabled?}
    LOG -->|Yes| DB[(SQLite prediction log)]
    LOG -->|No| DONE[No prediction row]
```

## 2. Entry points

### CLI — `main.py`

- `scan --value ... --type auto|url|message|qr` constructs `RiskEngine` and calls `scan`.
- `batch` reads a CSV column and scans each row with logging disabled.
- `status` reports DB counts, local model availability and local index counts.
- Training, collection, cleaning, evaluation, reporting and intelligence updates are separate explicit commands; they are not part of every scan.

### Streamlit — `app.py`

- `get_engine()` caches a `RiskEngine(log_predictions=False)`.
- `scan_input()` validates text and delegates to the same engine.
- UI does not create a second detector, open submitted links, or write raw prediction logs through this engine.
- The status tab reads model metadata/database counts; metadata display is not proof that the model binary exists.

## 3. Type routing

Implemented in `detection/risk_engine.py::scan`, `scan_qr_payload`:

| Input | Route |
|---|---|
| `auto` with `upi://` | UPI parser |
| `auto` with http/https/www or bare-domain URL | URL detector |
| `auto` otherwise | Message detector |
| explicit `url` | URL detector |
| explicit `message` | Message detector |
| explicit `qr` with UPI URI | UPI parser |
| explicit `qr` with URL/bare domain | URL detector |
| explicit `qr` with other text | Message detector |

Public scan inputs have length/type validation. The engine uses limits of 50,000 characters for message/QR and 8,192 for URL.

## 4. Message path

1. `MessageDetector.analyse` wraps untrusted input in an exception boundary.
2. `ScamPatternEngine.analyse` loads `indian_scam_patterns.json` through `load_kb`.
3. `match_indicators` applies normalized phrase matching and clause-aware negation checks.
4. `pattern_hits` applies required indicator/group counts and exclusion rules.
5. `match_imported_rules` applies the 594 embedded rules by rule type: regex, keyword proximity, URL-domain, UPI, and structure.
6. Imported matches are aggregated once per family and capped before becoming one bounded signal. The separate behavioural-convergence heuristic can add moderate suspicion.
7. Optional message ML runs only if `message_model.joblib` loads successfully. A model score is recorded diagnostically; a high score emits a bounded signal.
8. Message URL extraction handles Markdown destinations and ordinary URL/bare-domain text. Up to 20 URLs are analysed by the same URL detector; excess links are explicitly reported as omitted.
9. Additional deterministic multi-part rules cover selected UPI refund/collect, OTP disclosure, delivery-update, KYC-block and bank-impersonation patterns.
10. Sender string assessment is reported separately and has zero scoring weight.

## 5. URL/domain path

1. `URLDetector.analyse` normalizes the URL and extracts host and registered domain.
2. UPI deep links are handled as payment-intent URIs, not web pages.
3. The local `ThreatIndex` checks exact normalized URL records and separately scoped domain indicators.
4. `DomainDetector` adds Tranco popularity, curated verified-domain, brand impersonation, lure-token, fake-government suffix, IP-literal and punycode evidence.
5. `BrandImpersonationDetector` uses `brand_domains.json` and hostname-only comparisons, including selected confusable folding and edit-distance checks.
6. `extract_url_features` computes offline lexical/structural URL features; structural rules add bounded signals.
7. Optional URL ML runs only when `url_model.joblib` exists. Bare-homepage and popular/verified-domain cases suppress ML evidence because of documented training-distribution risk.
8. No submitted URL is opened. There is no scan-time DNS, WHOIS, certificate, redirect or page-content inspection.

## 6. Risk aggregation and verdict

Implemented in `RiskEngine._dimensions` and `_combine`:

- Message content, domain reputation, sender authenticity and threat intelligence remain separate evidence dimensions.
- Sender authenticity is not added to risk score.
- Message and domain signals are summed within their groups and bounded.
- When both message and domain risk are active, the engine combines them using the current 55% domain / 45% message weighting. When only one is active, it applies the current single-dimension factor. Verified threat evidence can raise the combined score.
- Corroborated multi-group behavioural evidence and selected high-risk multi-part signals can impose bounded decision floors.
- Selected fake-government/lure/brand combinations can also impose bounded heuristic floors.
- Final score is clipped to 0–100 and mapped using `SAFE_MAX = 29.9` and `SCAM_MIN = 70.0`.
- Confidence is an evidence-based heuristic indicator, not a calibrated probability of fraud.
- The result includes matched indicators, evidence sources, explanation and recommended action.

## 7. Data persistence and feed updates

- Runtime index is loaded from curated JSON and the local SQLite database.
- Prediction logging is optional and can be disabled by the UI/batch path.
- Feed collection and intelligence updates are separate commands. The scan path does not perform live feed lookups.
- Feed adapters preserve verified phishing, malware and unverified suspicious categories. Malware is not relabelled as phishing; URL evidence is not promoted to an entire domain unless the feed explicitly provides domain evidence.

## 8. Important execution conditions

| Component | Condition |
|---|---|
| Message/URL/brand ML | Matching `.joblib` artifact must exist and load. Metadata alone is insufficient. |
| Threat intelligence | Relevant feed records must have been collected/ingested into local DB. |
| Tranco reputation | Local Tranco snapshot must exist. |
| SQLite prediction logging | DB must be available and logging enabled. |
| Live DNS/WHOIS/redirect/page analysis | Not implemented in the current scan path. |

## 9. Verification status

This diagram was derived from source call paths in `main.py`, `app.py`, `detection/risk_engine.py`, `detection/message_detector.py`, `detection/scam_patterns.py`, `detection/imported_rule_engine.py`, `detection/url_detector.py`, `detection/domain_detector.py`, `database/repository.py`, and `models/prediction.py`.

No new test suite was run during this documentation-only audit. The existing regression suite includes message, URL, domain, risk, threat-index, prediction, training, evaluation and Streamlit tests; see `ALGORITHM_INVENTORY.md`.
