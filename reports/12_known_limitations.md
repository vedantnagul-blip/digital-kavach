# 12 - Known limitations and future improvements

## Evidence and data limitations

1. **No licensed real Indian scam-message corpus.** Hindi and Marathi coverage comes from synthetic, template-limited examples. The message model's high hard-negative false-positive rate (see report 08) is the direct consequence. Real, consented, de-identified Indian messages are the single highest-value next dataset.
2. **URL model distribution shift.** The URL model generalises to recent verified phishing URLs but is badly miscalibrated on legitimate-looking bare/structured URLs. This is a distribution-shift failure: PhiUSIIL's legitimate class was collected as full www. homepage URLs. The risk engine suppresses the ML signal for bare homepages and bounds ML evidence so it cannot produce a SCAM verdict alone. Measured flag rates: bare Tranco URLs 0.9742, www/index URLs 1.0.
3. **PhiUSIIL is historical and has no timestamps.** A true time-separated split on it is impossible; we use a domain-grouped split plus a separate recent-PhishTank temporal evaluation.
4. **LegitPhish was not downloaded** (Cloudflare challenge); its metadata is verified but no rows were used.
5. **URLhaus data was not collected** (mandatory Auth-Key; keyless downloads return HTTP 410). The `malware_urls` table is empty by design, not by oversight.
6. **OpenPhish community feed** is non-commercial and unverified; its rows can never produce a confirmed-malicious verdict.
7. **Tranco is not a safety certificate.** It is used only as a weak bounded reputation signal.
8. **Official domain register is curated, not exhaustive or independently certified.** A domain absent from it is NOT suspicious.
9. **I4C/CERT-In portals** were partly unreachable from this environment. Advisory behaviour is curated by hand with attribution; no automatic keyword extraction was performed.
10. **QR codes** are handled as decoded text payloads. No image/QR decoding library, no camera pipeline, and no real QR fraud image dataset are included.
11. **Deepfake / AI voice** is covered only by textual request-pattern indicators. There is no audio or video analysis.
12. **Sender authenticity** is reported separately and cannot be verified offline; SMS sender IDs are spoofable.

## Engineering limitations

- SQLite is a single-file local store; no signing/verification of update packages yet.
- No REST service, no UI (explicitly out of scope).
- The synthetic brand model is a weak auxiliary signal only.
- Prediction logs store verdicts/indicator IDs, never raw user text.

## Recommended next steps (priority order)

1. Obtain a licensed, de-identified, time-stamped Indian SMS/WhatsApp scam corpus (en/hi/mr) and re-evaluate with a time-separated test set.
2. Retrain the URL model on a legit class collected in the same format as inference traffic (or replace with a model trained on live-feed snapshots captured at report time).
3. Add signed update bundles (hash + signature verification) before any distribution.
4. Register for a URLhaus Auth-Key and confirm licence terms if malware coverage is required.
5. Add independent external validation on a held-out recent Indian phishing corpus and measure precision at realistic base rates (~1% phishing), not at the 42% dataset balance.
6. Add QR image decoding and audio deepfake screening only with properly licensed data.
