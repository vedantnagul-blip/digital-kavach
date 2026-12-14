# 11 - Test results

Executed: 2026-12-14T20:44:55+00:00

## Pytest

```
........................................................................ [ 98%]
.                                                                        [100%]
73 passed in 6.24s
```

Exit code: **0**

## Coverage of required cases

- Legitimate banking / OTP / KYC / customer-care messages (English, Hindi, Marathi)
- Fake KYC, UPI fraud, QR/UPI payloads, WhatsApp-style impersonation
- Phishing URLs, official bank domains, lookalike and homoglyph domains, unknown domains
- Fake job offers, investment fraud, digital arrest, government impersonation
- Malformed URLs, empty inputs, missing host
- Offline operation (network calls monkeypatched to fail)
- Failed feed updates, download retry limits, corrupted update rejection
- Domain-separated split leakage check, model artifact and metadata checks

## End-to-end system evaluation (synthetic case set)

- Cases: 36
- False positives: 0/21 (rate 0.0)
- False negatives: 0/15 (rate 0.0)
- Cases expected SCAM that did not reach SCAM: 0

> All evaluation cases are synthetic. These are NOT real-world accuracy estimates.
