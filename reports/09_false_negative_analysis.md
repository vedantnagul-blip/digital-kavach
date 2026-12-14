# 09 - False-negative analysis

- URL test false negatives: 440
- Most frequent FN domains:

  - `repl.co`: 229
  - `godaddysites.com`: 24
  - `com.de`: 5
  - `weebly.com`: 4
  - `x10.mx`: 2
  - `babar-ali.com`: 2
  - `transportesmagnificos.com.mx`: 2
  - `fleek.co`: 2
  - `ameliagosia.com.pl`: 2
  - `prefeituramunicipaldebarueri.top`: 1

## End-to-end system

- Risk-bearing cases: 15, false negatives: 0 (rate 0.0)
- Cases missed: []
- Cases expected SCAM that did not reach SCAM: 0 []

## Remaining limitations

- No licensed real Indian scam-message corpus was available; Hindi/Marathi coverage is synthetic.
- No real QR-code image dataset; only UPI/URL payloads are analysed.
- Unknown/newly registered phishing domains absent from feeds can be missed.
- Deepfake audio/video analysis is out of scope (text patterns only).
