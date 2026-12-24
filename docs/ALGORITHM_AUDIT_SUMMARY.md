# Digital Kavach — Algorithm Audit Summary

**Audited branch:** `main`  
**Audited commit:** `e208071bdea3fdccc126dbd025a5c61b8f1d3115`  
**Audit date:** 24 December 2026

## In simple words

Digital Kavach is currently a **rules-first scam detection system with optional locally trained machine-learning models**.

It does not depend on a paid AI API. The main scan path combines:
- scam-message patterns and behavioural indicators;
- suspicious URL and domain structure;
- brand impersonation checks;
- locally stored threat-intelligence records;
- optional local ML model scores;
- an explainable risk engine that combines evidence into a verdict.

The Streamlit UI and command-line interface use the same Python detection engine.

## What is implemented today?

| Area | Current status | Simple explanation |
|---|---|---|
| Message detection | Implemented | Finds combinations of suspicious behaviour, not just one word such as “OTP” or “urgent”. |
| Imported rules | Implemented | Executes 594 rule definitions embedded in the main message knowledge base. |
| URL extraction | Implemented | Finds links inside normal text and Markdown. |
| Embedded URL analysis | Implemented | Analyses up to 20 links found in a message. |
| URL structure checks | Implemented | Examines URL/hostname structure, suspicious words, extensions, entropy and IP literals. |
| Brand impersonation | Implemented | Detects selected typosquats, homoglyphs, deceptive subdomains and aliases. |
| UPI QR parsing | Implemented | Reads UPI payment-intent fields without opening the link. |
| Threat intelligence | Implemented, data-dependent | Checks local records from collected feeds; scans do not query feeds live. |
| Machine learning | Implemented in code, conditional at runtime | Training and inference code exist, but the audited Git tree does not contain model binaries. |
| Risk scoring | Implemented | Combines evidence and classifies SAFE, SUSPICIOUS or SCAM. |
| Streamlit UI | Implemented | Browser interface delegates to the same RiskEngine as the CLI. |
| DNS / WHOIS / domain age / TLS / redirects / page content | Not implemented in scan path | The current URL scan is offline and does not visit submitted websites. |

## The algorithms you actually use

- **Regex matching:** checks structured patterns and URL/message formats.
- **Keyword matching:** detects known behavioural phrases in English, Hindi and Marathi.
- **Keyword proximity:** checks whether two suspicious expressions occur close together.
- **Behavioural pattern matching:** requires combinations of indicator groups.
- **Weighted scoring:** converts signals into bounded risk evidence.
- **TF-IDF + classical ML:** optional message, URL and brand model families.
- **URL feature engineering:** extracts numeric characteristics of URL strings.
- **Homoglyph folding + Levenshtein distance:** checks selected brand lookalikes.
- **Threat-intelligence lookup:** matches exact local URL/domain indicators.
- **Threshold-based classification:** turns the combined score into a verdict.

There is no verified transformer/LLM, neural network, Naive Bayes or XGBoost detector in the current code.

## Most important audit discoveries

<box border radius="lg" padding={3} gap={2}>
  <badge color="danger">Important</badge>
  **1. ML model binaries are not in the audited Git tree.**

  Metadata files exist, but the required `.joblib` files are not tracked. On a clean clone, rules and knowledge-base detection can still work, but ML inference is not guaranteed.
  <divider color="subtle"/>
  <badge color="warning">Needs attention</badge>
  **2. Training datasets are not fully reproducible from the clone.**

  The raw and processed data directories contain placeholders rather than the CSV inputs required by the trainer.
  <divider color="subtle"/>
  <badge color="warning">Needs attention</badge>
  **3. Multilingual accuracy is not independently established.**

  Hindi/Marathi phrase rules exist, but much of the Indian-language model data is synthetic. There is no independent human-reviewed multilingual benchmark in the tracked validation directory.
  <divider color="subtle"/>
  <badge color="warning">Needs attention</badge>
  **4. Historical model metadata needs regeneration.**

  The committed message-model metadata describes a random split, while current training code uses grouped stratification. URL metadata also does not fully reflect the current trainer's validation/control flow.
</box>

## What the model files mean

| Model | Intended job | Actual caution |
|---|---|---|
| Message model | Identify scam-like message text | Metadata warns most Indian-language examples are synthetic. |
| URL model | Classify URL-string features | Historical dataset and distribution-shift limitations apply. |
| Brand model | Support lookalike detection | Trained entirely on synthetic `.example` lookalikes; it is only weak supporting evidence. |

A metadata JSON is not the trained model. The model must exist as a compatible `.joblib` artifact and load successfully.

## What is not part of current scanning?

The URL detector does not:
- perform DNS resolution;
- perform WHOIS or domain-age lookups;
- inspect TLS certificates;
- follow redirects;
- open or scrape website pages;
- submit data to a cloud AI service.

Threat feeds are collected/updated separately and then checked locally.

## Recommended order of work

1. Make model artifact availability and version/hash checks clear in the UI and CLI.
2. Regenerate models and metadata together from a reproducible, versioned data manifest.
3. Build an independent human-reviewed English/Hindi/Marathi/Hinglish message validation corpus.
4. Build an independent temporal URL benchmark with domain-level leakage prevention.
5. Report per-language, false-positive and false-negative metrics; do not rely on accuracy alone.
6. Keep optional live enrichment separate from the privacy-preserving offline scan path.

## Final status

**The codebase contains substantial implemented detection logic, training pipelines and tests. It is not yet independently validated as a production-grade scam prevention service.** Passing unit tests or displaying high historical model metrics does not establish real-world protection.

See:
- [Algorithm inventory](ALGORITHM_INVENTORY.md)
- [Algorithm gaps and recommendations](ALGORITHM_GAPS_AND_RECOMMENDATIONS.md)
- [Verified detection pipeline](DETECTION_PIPELINE.md)
- [Knowledge-base usage](KNOWLEDGE_BASE_USAGE.md)
- [ML model inventory](ML_MODEL_INVENTORY.md)
- [Release readiness](RELEASE_READINESS.md)
