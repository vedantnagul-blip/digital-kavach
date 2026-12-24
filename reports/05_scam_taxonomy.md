# 05 - Indian scam taxonomy

Generated: 2026-12-14T20:40:45+00:00

Categories: 20. Distinct behavioural patterns: 20. Shared indicator groups: 16.

This is a behaviour taxonomy, not a keyword blocklist. A pattern fires only when `min_indicators >= 2` AND `min_indicator_groups >= 2` AND all `required_groups` are present.

| ID | Category | Description |
|---|---|---|
| banking_fraud | Banking fraud | Unauthorised account access, fake alerts and credential harvesting |
| upi_fraud | UPI fraud | Collect requests, UPI PIN theft and payment-redirection tricks |
| qr_code_fraud | QR-code fraud | Malicious QR codes and 'scan to receive money' reversal |
| whatsapp_fraud | WhatsApp fraud | Account takeover, impersonation and WhatsApp-Web renting |
| sms_phishing | SMS phishing | Smishing links and fake bank alerts over SMS |
| fake_kyc | Fake KYC | e-KYC / PAN / Aadhaar re-verification lures |
| digital_arrest | Digital arrest | Video-call law-enforcement impersonation and virtual confinement |
| fake_job_offer | Fake job offers | Work-from-home, task-based and CAPTCHA job rackets |
| investment_fraud | Investment / stock-market fraud | Fake trading apps, guaranteed returns and pig-butchering |
| loan_fraud | Loan fraud | Instant-loan apps demanding upfront fees and data |
| courier_scam | Courier / parcel scams | Fake customs holds and redelivery fees |
| government_impersonation | Government impersonation | Fake officials, schemes and subsidy lures |
| fake_customer_care | Fake customer-care support | Fraudulent helplines and remote-access demands |
| social_media_impersonation | Social-media impersonation | Cloned profiles and fake brand pages |
| electricity_bill_scam | Electricity / utility bill scams | Threats of immediate disconnection |
| sim_card_scam | SIM-card scams | Fake SIM blocking / e-SIM upgrade lures |
| insurance_scam | Insurance scams | Fake policy lapse, premium refund and maturity claims |
| scholarship_fraud | Education / scholarship fraud | Fake scholarships, fees and admission offers |
| ecommerce_fraud | E-commerce fraud | Fake refunds, fake delivery and payment-page clones |
| deepfake_ai_impersonation | Deepfake / AI impersonation | Cloned voices and video used to request money |

## Patterns

| Pattern ID | Category | Risk | Confidence | Example origin | Source | Verification |
|---|---|---|---|---|---|---|
| IN-BANK-001 | banking_fraud | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-UPI-001 | upi_fraud | critical | 0.95 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-QR-001 | qr_code_fraud | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-WA-001 | whatsapp_fraud | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-SMS-001 | sms_phishing | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-KYC-001 | fake_kyc | critical | 0.95 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-DA-001 | digital_arrest | critical | 0.98 | synthetic_illustration_of_verified_I4C_advisory | I4C advisory dated 6 March 2025 (digital arrest); public I4C | verified_advisory_behaviour |
| IN-JOB-001 | fake_job_offer | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-INV-001 | investment_fraud | critical | 0.95 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-LOAN-001 | loan_fraud | critical | 0.95 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-COURIER-001 | courier_scam | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-GOV-001 | government_impersonation | critical | 0.95 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-CC-001 | fake_customer_care | critical | 0.95 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-SOC-001 | social_media_impersonation | high | 0.85 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-ELEC-001 | electricity_bill_scam | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-SIM-001 | sim_card_scam | critical | 0.92 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-INS-001 | insurance_scam | critical | 0.92 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-EDU-001 | scholarship_fraud | high | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-ECOM-001 | ecommerce_fraud | critical | 0.93 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |
| IN-AI-001 | deepfake_ai_impersonation | critical | 0.9 | synthetic | Curated from published Indian cybercrime advisory themes (I4 | verified_advisory_behaviour |

## Languages

Every pattern has English, Hindi and Marathi examples. All example messages are **synthetic**; the digital-arrest *behaviour* is attributed to the I4C advisory dated 6 March 2025.

## Behavioural indicator groups

- `pressure_deadline` (group `pressure`, weight 1.0, 17 multilingual phrases)
- `threat_legal` (group `pressure`, weight 1.5, 22 multilingual phrases)
- `credential_request` (group `credential`, weight 2.0, 27 multilingual phrases)
- `payment_redirect` (group `payment`, weight 2.0, 32 multilingual phrases)
- `collect_request_qr` (group `payment`, weight 2.0, 16 multilingual phrases)
- `suspicious_link` (group `link`, weight 1.0, 13 multilingual phrases)
- `impersonation_authority` (group `impersonation`, weight 1.0, 23 multilingual phrases)
- `impersonation_brand` (group `impersonation`, weight 1.0, 15 multilingual phrases)
- `reward_bait` (group `reward`, weight 1.5, 28 multilingual phrases)
- `remote_access` (group `remote_access`, weight 2.0, 14 multilingual phrases)
- `secrecy_isolation` (group `secrecy`, weight 1.5, 12 multilingual phrases)
- `verification_claim` (group `verification`, weight 0.8, 23 multilingual phrases)
- `contact_redirect` (group `contact_redirect`, weight 1.0, 10 multilingual phrases)
- `courier_context` (group `courier_context`, weight 0.5, 13 multilingual phrases)
- `utility_context` (group `utility_context`, weight 0.5, 10 multilingual phrases)
- `identity_impersonation` (group `impersonation`, weight 1.5, 10 multilingual phrases)
