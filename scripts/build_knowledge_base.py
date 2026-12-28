#!/usr/bin/env python3
"""Phase 5 - build the Indian scam knowledge base (reproducible).

Run:  python scripts/build_knowledge_base.py

Produces:
  knowledge_base/scam_taxonomy.json
  knowledge_base/indian_scam_patterns.json
  knowledge_base/brand_domains.json
  knowledge_base/verified_domains.json
  data/synthetic/indian_scam_messages.csv          (training pool, synthetic)
  data/synthetic/indian_holdout_eval.csv           (held-out hard negatives, synthetic)

Design rule: patterns describe BEHAVIOUR, not single keywords. A pattern fires
only when >=2 distinct behavioural indicator groups are present. Examples are
explicitly labelled synthetic; advisory-derived behaviour is attributed.
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA, KB  # noqa: E402
from datasets.downloaders import utcnow  # noqa: E402
from threat_intelligence.tranco import load_ranks  # noqa: E402

TODAY = date.today().isoformat()

# ---------------------------------------------------------------- indicator library
# A shared, deliberately small library. Patterns REFERENCE these ids.
INDICATORS = [
    {
        "id": "pressure_deadline",
        "group": "pressure",
        "weight": 1.0,
        "any_of": [
            "within 24 hours",
            "within 2 hours",
            "immediately",
            "today itself",
            "last date",
            "urgent",
            "act now",
            "account will be blocked",
            "last warning",
            "final notice",
            "24 तासांत",
            "तुरंत",
            "आज ही",
            "अंतिम सूचना",
            "तातडीने",
            "त्वरित",
            "अंतिम तारीख",
        ],
    },
    {
        "id": "threat_legal",
        "group": "pressure",
        "weight": 1.5,
        "any_of": [
            "arrest warrant",
            "legal action",
            "case registered",
            "police complaint",
            "will be arrested",
            "cbi",
            "enforcement directorate",
            "customs",
            "court",
            "digital arrest",
            "गिरफ्तारी वारंट",
            "कानूनी कार्रवाई",
            "मामला दर्ज",
            "पुलिस",
            "अटक",
            "गुन्हा दाखल",
            "अटक वॉरंट",
            "कायदेशीर कारवाई",
            "गुन्हा दाखल",
            "पोलीस",
            "अटक",
            "कोर्ट",
        ],
    },
    {
        "id": "credential_request",
        "group": "credential",
        "weight": 2.0,
        "any_of": [
            "share your otp",
            "send otp",
            "enter your pin",
            "share cvv",
            "confirm your password",
            "enter upi pin",
            "share the code",
            "verify your card number",
            "confirm your card number",
            "confirm your password",
            "provide your mpin",
            "debugging code",
            "enter your upi pin",
            "enter your mpin",
            "upi pin",
            "ओटीपी साझा करें",
            "पिन दर्ज करें",
            "सीवीवी",
            "पासवर्ड",
            "यूपीआई पिन",
            "कोड भेजें",
            "ओटीपी शेअर करा",
            "पिन टाका",
            "सीव्हीव्ही",
            "पासवर्ड",
            "यूपीआय पिन",
            "कोड पाठवा",
        ],
    },
    {
        "id": "payment_redirect",
        "group": "payment",
        "weight": 2.0,
        "any_of": [
            "pay a fee",
            "processing fee",
            "security deposit",
            "transfer the amount",
            "refundable deposit",
            "pay to verify",
            "pay the penalty",
            "penalty to this",
            "pay to avoid disconnection",
            "call this number immediately and pay",
            "send money to",
            "settle the case",
            "clear your name",
            "advance payment",
            "activation fee",
            "registration fee",
            "refundable activation fee",
            "pay a fee",
            "शुल्क जमा करें",
            "प्रोसेसिंग फीस",
            "सिक्योरिटी डिपॉजिट",
            "सिक्युरिटी डिपॉजिट",
            "राशि ट्रांसफर करें",
            "भुगतान करें",
            "जमा करें",
            "एक्टिवेशन शुल्क",
            "शुल्क भरा",
            "प्रोसेसिंग फी",
            "सिक्युरिटी डिपॉझिट",
            "रक्कम ट्रान्सफर करा",
            "पैसे पाठवा",
            "डिपॉझिट भरा",
        ],
    },
    {
        "id": "collect_request_qr",
        "group": "payment",
        "weight": 2.0,
        "any_of": [
            "scan this qr",
            "scan the qr code",
            "collect request",
            "money request",
            "pay by scanning",
            "qr code bhejo",
            "request money",
            "approve the collect request",
            "क्यूआर स्कैन करें",
            "क्यूआर कोड",
            "मनी रिक्वेस्ट",
            "कलेक्ट रिक्वेस्ट स्वीकार करें",
            "क्यूआर स्कॅन करा",
            "क्यूआर कोड",
            "मनी रिक्वेस्ट",
            "कलेक्ट रिक्वेस्ट मंजूर करा",
        ],
    },
    {
        "id": "suspicious_link",
        "group": "link",
        "weight": 1.0,
        "any_of": [
            "bit.ly/",
            "tinyurl",
            "shorturl",
            "click here to verify",
            "open this link",
            "update now at",
            "verify at http",
            "lnkd.in",
            "cutt.ly",
            "इस लिंक पर",
            "लिंक खोलें",
            "या लिंकवर",
            "लिंक उघडा",
        ],
    },
    {
        "id": "impersonation_authority",
        "group": "impersonation",
        "weight": 1.0,
        "any_of": [
            "reserve bank of india",
            "rbi officer",
            "income tax department",
            "police station",
            "cbi officer",
            "cbi",
            "rbi",
            "trai",
            "narcotics",
            "ministry of",
            "govt official",
            "police",
            "customs",
            "भारतीय रिजर्व बैंक",
            "आयकर विभाग",
            "पुलिस अधिकारी",
            "सरकारी अधिकारी",
            "सीबीआई",
            "रिझर्व्ह बँक",
            "कर विभाग",
            "पोलीस अधिकारी",
            "सरकारी अधिकारी",
            "सीबीआय",
        ],
    },
    {
        "id": "impersonation_brand",
        "group": "impersonation",
        "weight": 1.0,
        "any_of": [
            "sbi",
            "hdfc",
            "icici",
            "axis bank",
            "paytm",
            "phonepe",
            "google pay",
            "amazon",
            "flipkart",
            "customer care",
            "helpdesk",
            "ग्राहक सेवा",
            "कस्टमर केयर",
            "ग्राहक सेवा केंद्र",
            "हेल्पडेस्क",
        ],
    },
    {
        "id": "reward_bait",
        "group": "reward",
        "weight": 1.5,
        "any_of": [
            "you have won",
            "congratulations you won",
            "guaranteed returns",
            "daily profit",
            "cashback of",
            "lottery",
            "free gift",
            "work from home",
            "earn 5000 daily",
            "selected for a job",
            "prize money",
            "cashback",
            "you have received",
            "earn daily",
            "आपने जीता",
            "गारंटीड रिटर्न",
            "रोज़ कमाएं",
            "लॉटरी",
            "मुफ्त उपहार",
            "पुरस्कार",
            "कैशबैक",
            "तुम्ही जिंकले",
            "हमीदार परतावा",
            "रोज कमवा",
            "लॉटरी",
            "मोफत भेट",
            "बक्षीस",
            "कॅशबॅक",
        ],
    },
    {
        "id": "remote_access",
        "group": "remote_access",
        "weight": 2.0,
        "any_of": [
            "install this app",
            "download anydesk",
            "screen share",
            "teamviewer",
            "remote access",
            "apk file",
            "install the apk",
            "give access to your screen",
            "यह ऐप इंस्टॉल करें",
            "स्क्रीन शेयर",
            "एपीके",
            "हे अ‍ॅप इन्स्टॉल करा",
            "स्क्रीन शेअर",
            "एपीके",
        ],
    },
    {
        "id": "secrecy_isolation",
        "group": "secrecy",
        "weight": 1.5,
        "any_of": [
            "do not tell anyone",
            "stay on the video call",
            "keep the camera on",
            "do not disconnect",
            "confidential investigation",
            "remain on call",
            "किसी को न बताएं",
            "वीडियो कॉल पर बने रहें",
            "कॉल न काटें",
            "कोणालाही सांगू नका",
            "व्हिडिओ कॉलवर रहा",
            "कॉल न कापा",
        ],
    },
    {
        "id": "verification_claim",
        "group": "verification",
        "weight": 0.8,
        "any_of": [
            "kyc update",
            "kyc verification",
            "re-kyc",
            "pan card update",
            "aadhaar link",
            "sim blocked",
            "meter verification",
            "policy lapse",
            "account suspended",
            "bill overdue",
            "e-kyc",
            "केवाईसी अपडेट",
            "आधार लिंक",
            "सिम बंद",
            "पॉलिसी लैप्स",
            "बिल बकाया",
            "खाते निलंबित",
            "केवायसी अपडेट",
            "आधार लिंक",
            "सिम बंद",
            "पॉलिसी बंद",
            "बिल थकबाकी",
            "खाते निलंबित",
        ],
    },
    {
        "id": "contact_redirect",
        "group": "contact_redirect",
        "weight": 1.0,
        "any_of": [
            "call this number",
            "whatsapp us at",
            "contact on whatsapp",
            "call our executive",
            "telegram id",
            "personal number",
            "इस नंबर पर कॉल करें",
            "व्हाट्सएप करें",
            "या नंबरवर कॉल करा",
            "व्हॉट्सअ‍ॅप करा",
        ],
    },
    {
        "id": "courier_context",
        "group": "courier_context",
        "weight": 0.5,
        "any_of": [
            "parcel",
            "courier",
            "customs",
            "redelivery",
            "delivery fee",
            "पार्सल",
            "कुरियर",
            "कस्टम्स",
            "डिलीवरी शुल्क",
            "पार्सल",
            "कुरिअर",
            "कस्टम्स",
            "डिलिव्हरी शुल्क",
        ],
    },
    {
        "id": "utility_context",
        "group": "utility_context",
        "weight": 0.5,
        "any_of": [
            "electricity bill",
            "power connection",
            "connection will be cut",
            "bill is overdue",
            "बिजली बिल",
            "कनेक्शन काट",
            "बकाया बिल",
            "वीज बिल",
            "कनेक्शन तोडले",
            "थकबाकी",
        ],
    },
    {
        "id": "identity_impersonation",
        "group": "impersonation",
        "weight": 1.5,
        "any_of": [
            "i am your boss",
            "it's me your friend",
            "new number",
            "i am in an emergency",
            "send money urgently",
            "मैं आपका बॉस",
            "मेरा नया नंबर",
            "मी तुझा मित्र",
            "माझा नवीन नंबर",
            "तातडीने पैसे पाठव",
        ],
    },
]

TAXONOMY = [
    (
        "banking_fraud",
        "Banking fraud",
        "Unauthorised account access, fake alerts and credential harvesting",
    ),
    ("upi_fraud", "UPI fraud", "Collect requests, UPI PIN theft and payment-redirection tricks"),
    ("qr_code_fraud", "QR-code fraud", "Malicious QR codes and 'scan to receive money' reversal"),
    (
        "whatsapp_fraud",
        "WhatsApp fraud",
        "Account takeover, impersonation and WhatsApp-Web renting",
    ),
    ("sms_phishing", "SMS phishing", "Smishing links and fake bank alerts over SMS"),
    ("fake_kyc", "Fake KYC", "e-KYC / PAN / Aadhaar re-verification lures"),
    (
        "digital_arrest",
        "Digital arrest",
        "Video-call law-enforcement impersonation and virtual confinement",
    ),
    ("fake_job_offer", "Fake job offers", "Work-from-home, task-based and CAPTCHA job rackets"),
    (
        "investment_fraud",
        "Investment / stock-market fraud",
        "Fake trading apps, guaranteed returns and pig-butchering",
    ),
    ("loan_fraud", "Loan fraud", "Instant-loan apps demanding upfront fees and data"),
    ("courier_scam", "Courier / parcel scams", "Fake customs holds and redelivery fees"),
    (
        "government_impersonation",
        "Government impersonation",
        "Fake officials, schemes and subsidy lures",
    ),
    (
        "fake_customer_care",
        "Fake customer-care support",
        "Fraudulent helplines and remote-access demands",
    ),
    (
        "social_media_impersonation",
        "Social-media impersonation",
        "Cloned profiles and fake brand pages",
    ),
    (
        "electricity_bill_scam",
        "Electricity / utility bill scams",
        "Threats of immediate disconnection",
    ),
    ("sim_card_scam", "SIM-card scams", "Fake SIM blocking / e-SIM upgrade lures"),
    ("insurance_scam", "Insurance scams", "Fake policy lapse, premium refund and maturity claims"),
    (
        "scholarship_fraud",
        "Education / scholarship fraud",
        "Fake scholarships, fees and admission offers",
    ),
    ("ecommerce_fraud", "E-commerce fraud", "Fake refunds, fake delivery and payment-page clones"),
    (
        "deepfake_ai_impersonation",
        "Deepfake / AI impersonation",
        "Cloned voices and video used to request money",
    ),
]


def P(
    pid,
    cat,
    desc,
    examples,
    indicators,
    required_groups,
    risk,
    confidence,
    source,
    origin,
    notes="",
    extra_conditions=None,
):
    conditions = {
        "min_indicators": 2,
        "min_indicator_groups": 2,
        "required_groups": required_groups,
        "never_fire_on_single_keyword": True,
    }
    if extra_conditions:
        conditions.update(extra_conditions)
    return {
        "id": pid,
        "category": cat,
        "description": desc,
        "examples": [
            {"language": lang, "text": text, "example_origin": origin} for lang, text in examples
        ],
        "language": [e[0] for e in examples],
        "indicators": indicators,
        "behavioural_characteristics": notes,
        "detection_conditions": conditions,
        "risk_level": risk,
        "confidence": confidence,
        "source": source,
        "verification_status": "verified_advisory_behaviour"
        if "I4C" in source or "CERT-In" in source
        else "curated_research_pattern",
        "example_origin": origin,
        "last_updated": TODAY,
        "version": "1.0",
    }


SYN = "synthetic"
ADV = "synthetic_illustration_of_verified_I4C_advisory"
I4C = "I4C advisory dated 6 March 2025 (digital arrest); public I4C/NCRP guidance"
CUR = "Curated from published Indian cybercrime advisory themes (I4C/CERT-In/CyberDost); example is synthetic"

PATTERNS = [
    P(
        "IN-BANK-001",
        "banking_fraud",
        "Fake bank alert claiming account suspension and asking for credentials via a link.",
        [
            (
                "en",
                "Your SBI account will be blocked today. Verify immediately at http://sbi-verify.example/update and share the OTP sent to you.",
            ),
            (
                "hi",
                "आपका एसबीआई खाता आज बंद हो जाएगा। तुरंत http://sbi-verify.example/update पर जाकर ओटीपी साझा करें।",
            ),
            (
                "mr",
                "तुमचे एसबीआय खाते आज बंद होईल. त्वरित http://sbi-verify.example/update वर जाऊन ओटीपी शेअर करा.",
            ),
        ],
        [
            "pressure_deadline",
            "credential_request",
            "suspicious_link",
            "impersonation_brand",
            "verification_claim",
        ],
        ["credential"],
        "high",
        0.9,
        CUR,
        SYN,
    ),
    P(
        "IN-UPI-001",
        "upi_fraud",
        "A 'money incoming' trick where the victim is asked to approve a collect request or enter a UPI PIN.",
        [
            (
                "en",
                "You have received Rs 5,000 cashback. Approve the collect request and enter your UPI PIN to receive it.",
            ),
            ("hi", "आपको ₹5,000 कैशबैक मिला है। कलेक्ट रिक्वेस्ट स्वीकार करें और यूपीआई पिन दर्ज करें।"),
            ("mr", "तुम्हाला ₹5,000 कॅशबॅक मिळाला आहे. कलेक्ट रिक्वेस्ट मंजूर करा आणि यूपीआय पिन टाका."),
        ],
        ["reward_bait", "collect_request_qr", "credential_request"],
        ["credential", "payment"],
        "critical",
        0.95,
        CUR,
        SYN,
    ),
    P(
        "IN-QR-001",
        "qr_code_fraud",
        "Fraudster sends a QR code claiming it is needed to receive a refund; scanning actually authorises a debit.",
        [
            (
                "en",
                "To get your refund scan this QR code and approve the money request within 2 hours.",
            ),
            ("hi", "रिफंड पाने के लिए इस क्यूआर कोड को स्कैन करें और 2 घंटे में मनी रिक्वेस्ट स्वीकार करें।"),
            ("mr", "रिफंड मिळवण्यासाठी हा क्यूआर कोड स्कॅन करा व 2 तासांत मनी रिक्वेस्ट मंजूर करा."),
        ],
        ["collect_request_qr", "pressure_deadline", "reward_bait"],
        ["payment", "pressure"],
        "high",
        0.9,
        CUR,
        SYN,
    ),
    P(
        "IN-WA-001",
        "whatsapp_fraud",
        "Known-contact impersonation from a 'new number' asking for an urgent transfer.",
        [
            (
                "en",
                "Hi, this is my new number. I am in an emergency, send money urgently to this UPI id and do not tell anyone.",
            ),
            (
                "hi",
                "नमस्ते, मेरा नया नंबर है। मैं इमरजेंसी में हूँ, इस यूपीआई आईडी पर तुरंत पैसे भेजें और किसी को न बताएं।",
            ),
            (
                "mr",
                "नमस्कार, माझा नवीन नंबर आहे. मी अडचणीत आहे, या यूपीआय आयडीवर तातडीने पैसे पाठव आणि कोणालाही सांगू नकोस.",
            ),
        ],
        ["identity_impersonation", "payment_redirect", "secrecy_isolation", "pressure_deadline"],
        ["impersonation", "payment"],
        "high",
        0.9,
        CUR,
        SYN,
    ),
    P(
        "IN-SMS-001",
        "sms_phishing",
        "Smishing SMS with a shortened link and a KYC deadline.",
        [
            (
                "en",
                "Last warning: complete KYC update within 24 hours or your account will be blocked. Click here to verify: bit.ly/kyc-upd",
            ),
            (
                "hi",
                "अंतिम सूचना: 24 तासांत केवाईसी अपडेट करें वरना खाता बंद हो जाएगा। लिंक खोलें: bit.ly/kyc-upd",
            ),
            (
                "mr",
                "अंतिम सूचना: 24 तासांत केवायसी अपडेट करा नाहीतर खाते बंद होईल. लिंक उघडा: bit.ly/kyc-upd",
            ),
        ],
        ["pressure_deadline", "verification_claim", "suspicious_link"],
        ["pressure", "link"],
        "high",
        0.9,
        CUR,
        SYN,
    ),
    P(
        "IN-KYC-001",
        "fake_kyc",
        "Fake re-KYC flow requesting Aadhaar/PAN plus an OTP through an unofficial link.",
        [
            (
                "en",
                "Dear customer, re-KYC is pending. Open this link, verify your card number and share the OTP within 2 hours.",
            ),
            ("hi", "प्रिय ग्राहक, री-केवाईसी लंबित है। इस लिंक पर जाएं, कार्ड नंबर और ओटीपी साझा करें।"),
            ("mr", "प्रिय ग्राहक, री-केवायसी प्रलंबित आहे. या लिंकवर जा, कार्ड क्रमांक व ओटीपी शेअर करा."),
        ],
        ["verification_claim", "credential_request", "suspicious_link", "pressure_deadline"],
        ["credential", "verification"],
        "critical",
        0.95,
        CUR,
        SYN,
    ),
    P(
        "IN-DA-001",
        "digital_arrest",
        "Four-stage digital-arrest pattern: impersonation, intimidation, video-call confinement, then extortion.",
        [
            (
                "en",
                "This is CBI. A case is registered against you for money laundering. Stay on the video call, do not tell anyone, and transfer the security deposit to clear your name.",
            ),
            (
                "hi",
                "यह सीबीआई है, आपके खिलाफ मनी लॉन्ड्रिंग का मामला दर्ज है। वीडियो कॉल पर बने रहें, किसी को न बताएं और नाम साफ करने के लिए सिक्योरिटी डिपॉजिट जमा करें।",
            ),
            (
                "mr",
                "ही सीबीआय आहे, तुमच्याविरुद्ध मनी लॉन्ड्रिंगचा गुन्हा दाखल आहे. व्हिडिओ कॉलवर रहा, कोणालाही सांगू नका व नाव साफ करण्यासाठी सिक्युरिटी डिपॉझिट भरा.",
            ),
        ],
        ["impersonation_authority", "threat_legal", "secrecy_isolation", "payment_redirect"],
        ["impersonation", "pressure", "payment"],
        "critical",
        0.98,
        I4C,
        ADV,
        "Behaviour sourced from the I4C advisory of 6 March 2025; the three example messages are synthetic.",
        extra_conditions={"required_indicators": ["secrecy_isolation"]},
    ),
    P(
        "IN-JOB-001",
        "fake_job_offer",
        "Work-from-home task racket: high daily earnings followed by an upfront 'training' or 'activation' fee.",
        [
            (
                "en",
                "You are selected for a work from home job. Earn 5000 daily. Pay a refundable activation fee of Rs 1,499 and whatsapp us at 9xxxxxxxxx.",
            ),
            (
                "hi",
                "आपको वर्क फ्रॉम होम जॉब मिली है। रोज़ 5000 कमाएं। ₹1,499 रिफंडेबल एक्टिवेशन शुल्क जमा करें और व्हाट्सएप करें।",
            ),
            (
                "mr",
                "तुम्हाला वर्क फ्रॉम होम जॉब मिळाली आहे. रोज 5000 कमवा. ₹1,499 परतावा शुल्क भरा व व्हॉट्सअ‍ॅप करा.",
            ),
        ],
        ["reward_bait", "payment_redirect", "contact_redirect"],
        ["reward", "payment"],
        "high",
        0.9,
        CUR,
        SYN,
    ),
    P(
        "IN-INV-001",
        "investment_fraud",
        "Fake trading app / WhatsApp group promising guaranteed returns and asking for a deposit.",
        [
            (
                "en",
                "Join our SEBI-style trading group. Guaranteed returns of 12% daily. Transfer the amount to this account and install the apk file.",
            ),
            (
                "hi",
                "हमारे ट्रेडिंग ग्रुप से जुड़ें। रोज़ 12% गारंटीड रिटर्न। राशि ट्रांसफर करें और एपीके फाइल इंस्टॉल करें।",
            ),
            (
                "mr",
                "आमच्या ट्रेडिंग ग्रुपमध्ये सामील व्हा. रोज 12% हमीदार परतावा. रक्कम ट्रान्सफर करा व एपीके फाइल इन्स्टॉल करा.",
            ),
        ],
        ["reward_bait", "payment_redirect", "remote_access"],
        ["reward", "payment"],
        "critical",
        0.95,
        CUR,
        SYN,
    ),
    P(
        "IN-LOAN-001",
        "loan_fraud",
        "Instant loan approved without checks, but an upfront processing fee and document upload are demanded.",
        [
            (
                "en",
                "Your instant loan of Rs 2,00,000 is approved. Pay a processing fee of Rs 2,999 today itself and share the OTP to disburse.",
            ),
            (
                "hi",
                "आपका ₹2,00,000 का तुरंत लोन स्वीकृत है। आज ही ₹2,999 प्रोसेसिंग फीस जमा करें और ओटीपी साझा करें।",
            ),
            ("mr", "तुमचे ₹2,00,000 चे तातडीचे कर्ज मंजूर आहे. आजच ₹2,999 प्रोसेसिंग फी भरा व ओटीपी शेअर करा."),
        ],
        ["reward_bait", "payment_redirect", "credential_request", "pressure_deadline"],
        ["payment", "credential"],
        "critical",
        0.95,
        CUR,
        SYN,
    ),
    P(
        "IN-COURIER-001",
        "courier_scam",
        "Fake parcel held by 'customs', with a small redelivery/customs fee and a payment link.",
        [
            (
                "en",
                "Your parcel is held by customs. Pay a fee of Rs 190 within 2 hours at http://parcel-redelivery.example/pay or it will be returned.",
            ),
            (
                "hi",
                "आपका पार्सल कस्टम्स में रुका है। 2 घंटे में ₹190 शुल्क जमा करें: http://parcel-redelivery.example/pay",
            ),
            (
                "mr",
                "तुमचे पार्सल कस्टम्समध्ये अडकले आहे. 2 तासांत ₹190 शुल्क भरा: http://parcel-redelivery.example/pay",
            ),
        ],
        ["pressure_deadline", "payment_redirect", "suspicious_link", "courier_context"],
        ["pressure", "payment"],
        "high",
        0.9,
        CUR,
        SYN,
        extra_conditions={"required_indicators": ["courier_context"]},
    ),
    P(
        "IN-GOV-001",
        "government_impersonation",
        "Fake government subsidy/scheme message demanding a fee or bank details.",
        [
            (
                "en",
                "Ministry of Home Affairs has approved your subsidy of Rs 25,000. Pay the verification fee and share your OTP to claim.",
            ),
            ("hi", "गृह मंत्रालय ने ₹25,000 की सब्सिडी स्वीकृत की है। सत्यापन शुल्क जमा करें और ओटीपी साझा करें।"),
            ("mr", "गृह मंत्रालयाने ₹25,000 चे अनुदान मंजूर केले आहे. पडताळणी शुल्क भरा व ओटीपी शेअर करा."),
        ],
        ["impersonation_authority", "reward_bait", "payment_redirect", "credential_request"],
        ["impersonation", "payment"],
        "critical",
        0.95,
        CUR,
        SYN,
        notes="Subsidy/fee solicitation; not a video-call confinement/extortion case.",
        extra_conditions={
            "excluded_indicators": ["secrecy_isolation", "threat_legal"],
            "excluded_groups": ["secrecy"],
        },
    ),
    P(
        "IN-CC-001",
        "fake_customer_care",
        "Fake helpline that asks to install a remote-access app to 'fix' a refund.",
        [
            (
                "en",
                "Customer care here. To process your refund install this app, give access to your screen and confirm your card number.",
            ),
            (
                "hi",
                "ग्राहक सेवा से बात कर रहे हैं। रिफंड के लिए यह ऐप इंस्टॉल करें, स्क्रीन शेयर करें और कार्ड नंबर बताएं।",
            ),
            ("mr", "ग्राहक सेवा बोलते आहे. रिफंडसाठी हे अ‍ॅप इन्स्टॉल करा, स्क्रीन शेअर करा व कार्ड क्रमांक सांगा."),
        ],
        ["impersonation_brand", "remote_access", "credential_request"],
        ["remote_access", "credential"],
        "critical",
        0.95,
        CUR,
        SYN,
    ),
    P(
        "IN-SOC-001",
        "social_media_impersonation",
        "Cloned profile of a person/brand soliciting payment via a personal number.",
        [
            (
                "en",
                "Official brand support page: you have won a free gift. Whatsapp us at 9xxxxxxxxx and pay the delivery fee.",
            ),
            ("hi", "ऑफिशियल ब्रांड पेज: आपको मुफ्त उपहार मिला है। व्हाट्सएप करें और डिलीवरी शुल्क जमा करें।"),
            ("mr", "अधिकृत ब्रँड पेज: तुम्हाला मोफत भेट मिळाली आहे. व्हॉट्सअ‍ॅप करा व डिलिव्हरी शुल्क भरा."),
        ],
        ["impersonation_brand", "reward_bait", "contact_redirect", "payment_redirect"],
        ["impersonation", "payment"],
        "high",
        0.85,
        CUR,
        SYN,
    ),
    P(
        "IN-ELEC-001",
        "electricity_bill_scam",
        "Threat of immediate power disconnection with a demand to call an unknown number and pay.",
        [
            (
                "en",
                "Your electricity bill is overdue. Connection will be cut within 2 hours. Call this number immediately and pay to avoid disconnection.",
            ),
            (
                "hi",
                "आपका बिजली बिल बकाया है। 2 घंटे में कनेक्शन काट दिया जाएगा। इस नंबर पर कॉल करें और भुगतान करें।",
            ),
            ("mr", "तुमचे वीज बिल थकबाकी आहे. 2 तासांत कनेक्शन तोडले जाईल. या नंबरवर कॉल करा व पैसे भरा."),
        ],
        [
            "pressure_deadline",
            "verification_claim",
            "contact_redirect",
            "payment_redirect",
            "utility_context",
        ],
        ["pressure", "payment"],
        "high",
        0.9,
        CUR,
        SYN,
        extra_conditions={"required_indicators": ["utility_context"]},
    ),
    P(
        "IN-SIM-001",
        "sim_card_scam",
        "Fake SIM/e-SIM upgrade that harvests an OTP.",
        [
            (
                "en",
                "Your SIM will be blocked today. For e-SIM upgrade open this link and share the OTP sent to you.",
            ),
            ("hi", "आज आपकी सिम बंद हो जाएगी। ई-सिम अपग्रेड के लिए इस लिंक पर जाएं और ओटीपी साझा करें।"),
            ("mr", "आज तुमची सिम बंद होईल. ई-सिम अपग्रेडसाठी या लिंकवर जा व ओटीपी शेअर करा."),
        ],
        ["pressure_deadline", "verification_claim", "credential_request", "suspicious_link"],
        ["credential", "pressure"],
        "critical",
        0.92,
        CUR,
        SYN,
    ),
    P(
        "IN-INS-001",
        "insurance_scam",
        "Fake policy lapse or maturity payout requiring an upfront 'processing' charge.",
        [
            (
                "en",
                "Your policy has lapsed. Pay a processing fee of Rs 950 immediately to release the maturity amount, and confirm your password.",
            ),
            (
                "hi",
                "आपकी पॉलिसी लैप्स हो गई है। मैच्योरिटी राशि के लिए तुरंत ₹950 प्रोसेसिंग फीस जमा करें और पासवर्ड बताएं।",
            ),
            (
                "mr",
                "तुमची पॉलिसी बंद झाली आहे. परिपक्व रकमेसाठी त्वरित ₹950 प्रोसेसिंग फी भरा व पासवर्ड सांगा.",
            ),
        ],
        ["verification_claim", "payment_redirect", "credential_request", "pressure_deadline"],
        ["payment", "credential"],
        "critical",
        0.92,
        CUR,
        SYN,
    ),
    P(
        "IN-EDU-001",
        "scholarship_fraud",
        "Fake scholarship selection with a 'registration fee' and document/OTP harvesting.",
        [
            (
                "en",
                "You are selected for a government scholarship of Rs 50,000. Pay the registration fee today and share your OTP to verify Aadhaar.",
            ),
            (
                "hi",
                "आपको ₹50,000 की सरकारी छात्रवृत्ति मिली है। आज ही पंजीकरण शुल्क जमा करें और आधार सत्यापन हेतु ओटीपी साझा करें।",
            ),
            (
                "mr",
                "तुम्हाला ₹50,000 ची सरकारी शिष्यवृत्ती मिळाली आहे. आजच नोंदणी शुल्क भरा व आधार पडताळणीसाठी ओटीपी शेअर करा.",
            ),
        ],
        ["impersonation_authority", "reward_bait", "payment_redirect", "credential_request"],
        ["reward", "payment"],
        "high",
        0.9,
        CUR,
        SYN,
    ),
    P(
        "IN-ECOM-001",
        "ecommerce_fraud",
        "Fake refund/cashback flow with a credential-collecting payment page.",
        [
            (
                "en",
                "Your refund is ready. Click here to verify, enter your upi pin and approve the money request.",
            ),
            ("hi", "आपका रिफंड तैयार है। यहाँ क्लिक करें, यूपीआई पिन दर्ज करें और मनी रिक्वेस्ट स्वीकार करें।"),
            ("mr", "तुमचा रिफंड तयार आहे. येथे क्लिक करा, यूपीआय पिन टाका व मनी रिक्वेस्ट मंजूर करा."),
        ],
        ["reward_bait", "suspicious_link", "credential_request", "collect_request_qr"],
        ["credential", "payment"],
        "critical",
        0.93,
        CUR,
        SYN,
    ),
    P(
        "IN-AI-001",
        "deepfake_ai_impersonation",
        "AI-cloned voice/video of a family member or executive requesting a secret urgent transfer.",
        [
            (
                "en",
                "It's me, your manager, on a video call. Do not tell anyone, this is confidential. Transfer the amount immediately to close the deal.",
            ),
            (
                "hi",
                "वीडियो कॉल पर मैं ही हूँ, आपका मैनेजर। किसी को न बताएं, यह गोपनीय है। राशि तुरंत ट्रांसफर करें।",
            ),
            (
                "mr",
                "व्हिडिओ कॉलवर मीच आहे, तुमचा मॅनेजर. कोणालाही सांगू नका, हे गोपनीय आहे. रक्कम त्वरित ट्रान्सफर करा.",
            ),
        ],
        ["identity_impersonation", "secrecy_isolation", "payment_redirect", "pressure_deadline"],
        ["impersonation", "payment"],
        "critical",
        0.9,
        CUR,
        SYN,
        "Behavioural only. This system does NOT perform audio/video deepfake analysis; it can only flag the request pattern in text.",
    ),
]

# ---------------------------------------------------------------- official brand domains
# Curated reference list. Tranco rank is attached as SUPPORTING evidence only.
BRANDS = [
    ("State Bank of India", ["sbi.co.in", "onlinesbi.sbi.co.in"], "bank", "https://www.sbi.co.in/"),
    ("HDFC Bank", ["hdfcbank.com"], "bank", "https://www.hdfcbank.com/"),
    ("ICICI Bank", ["icicibank.com"], "bank", "https://www.icicibank.com/"),
    ("Axis Bank", ["axisbank.com"], "bank", "https://www.axisbank.com/"),
    ("Punjab National Bank", ["pnbindia.in"], "bank", "https://www.pnbindia.in/"),
    ("Reserve Bank of India", ["rbi.org.in"], "regulator", "https://www.rbi.org.in/"),
    ("NPCI / UPI", ["npci.org.in"], "payments", "https://www.npci.org.in/"),
    ("PhonePe", ["phonepe.com"], "payments", "https://www.phonepe.com/"),
    ("Paytm", ["paytm.com"], "payments", "https://paytm.com/"),
    ("Google Pay", ["pay.google.com", "google.com"], "payments", "https://pay.google.com/"),
    ("PayPal", ["paypal.com"], "payments", "https://www.paypal.com/"),
    ("Amazon India", ["amazon.in"], "ecommerce", "https://www.amazon.in/"),
    ("Flipkart", ["flipkart.com"], "ecommerce", "https://www.flipkart.com/"),
    ("India Post", ["indiapost.gov.in"], "government", "https://www.indiapost.gov.in/"),
    ("Income Tax Department", ["incometax.gov.in"], "government", "https://www.incometax.gov.in/"),
    ("UIDAI", ["uidai.gov.in"], "government", "https://uidai.gov.in/"),
]


def main() -> None:
    KB.mkdir(parents=True, exist_ok=True)
    (DATA / "synthetic").mkdir(parents=True, exist_ok=True)
    ranks = load_ranks()

    tax = {
        "version": "1.0",
        "generated_at": utcnow(),
        "last_updated": TODAY,
        "categories": [{"id": c, "name": n, "description": d} for c, n, d in TAXONOMY],
        "note": "Taxonomy of scam behaviours; not a keyword blocklist.",
    }
    (KB / "scam_taxonomy.json").write_text(
        json.dumps(tax, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    kb = {
        "version": "1.0",
        "generated_at": utcnow(),
        "last_updated": TODAY,
        "pattern_count": len(PATTERNS),
        "indicator_library": INDICATORS,
        "patterns": PATTERNS,
        "usage_note": "A pattern fires only when detection_conditions are satisfied. Synthetic examples are NOT real incidents.",
    }
    (KB / "indian_scam_patterns.json").write_text(
        json.dumps(kb, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    brands = []
    for brand, domains, kind, ref in BRANDS:
        for d in domains:
            brands.append(
                {
                    "id": f"brand-{d}",
                    "brand": brand,
                    "domain": d,
                    "category": kind,
                    "source": ref,
                    "verification_status": "curated_official_reference",
                    "tranco_rank": ranks.get(d),
                    "tranco_evidence": "popularity support only, not proof of ownership",
                    "confidence": 0.8,
                    "created_at": utcnow(),
                    "last_verified_at": TODAY,
                    "expires_at": "",
                    "version": "1.0",
                }
            )
    (KB / "brand_domains.json").write_text(
        json.dumps(
            {"version": "1.0", "generated_at": utcnow(), "records": brands},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    verified = [
        {
            "id": b["id"],
            "domain": b["domain"],
            "category": b["category"],
            "source": b["source"],
            "verification_status": b["verification_status"],
            "tranco_rank": b["tranco_rank"],
            "confidence": b["confidence"],
            "created_at": b["created_at"],
            "last_verified_at": b["last_verified_at"],
            "expires_at": "",
            "version": "1.0",
        }
        for b in brands
    ]
    (KB / "verified_domains.json").write_text(
        json.dumps(
            {
                "version": "1.0",
                "generated_at": utcnow(),
                "warning": "These are curated official references, not an exhaustive allowlist. A domain not listed here is NOT automatically suspicious.",
                "records": verified,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    # ---- synthetic training corpus (distinct from the held-out set below) ----
    train_rows, holdout_rows = [], []

    def add_examples(pattern, pool, suffix=""):
        for ex in pattern["examples"]:
            pool.append(
                {
                    "text": ex["text"] + suffix,
                    "label": "scam",
                    "language": ex["language"],
                    "category": pattern["category"],
                    "pattern_id": pattern["id"],
                    "origin": "synthetic",
                }
            )

    for p in PATTERNS:
        add_examples(p, train_rows)
        # mild surface variation only (punctuation), no new vocabulary
        add_examples(p, train_rows, suffix=" Please respond quickly.")

    # Legitimate hard negatives - TRAIN pool (realistic bank/OTP/customer-care messages).
    safe_train = [
        (
            "en",
            "Your HDFC Bank account was credited with Rs 12,450 on 14-Dec. Available balance Rs 38,210. Do not share your OTP with anyone.",
        ),
        (
            "en",
            "Your OTP for login is 482913. It is valid for 5 minutes. If you did not initiate this, call the number on the back of your card.",
        ),
        (
            "en",
            "Dear customer, your electricity bill of Rs 1,240 is due on 20 Dec. Pay through the official app or at any authorised centre.",
        ),
        (
            "en",
            "Your order #A19384 has been shipped and will arrive on 17 Dec. Track it in the app.",
        ),
        ("en", "Reminder: your KYC documents are complete. No action is required from you."),
        ("en", "Your monthly statement is ready. Log in to the official banking app to view it."),
        ("en", "Thank you for contacting customer care. Your ticket 44821 has been closed."),
        (
            "en",
            "Rs 350.00 debited from your account towards your mobile recharge. Reference TXN88312.",
        ),
        ("hi", "आपके खाते में ₹12,450 जमा हुए। उपलब्ध शेष ₹38,210 है। अपना ओटीपी किसी के साथ साझा न करें।"),
        ("hi", "आपका बिजली बिल ₹1,240 है, अंतिम तिथि 20 दिसंबर। आधिकारिक ऐप से भुगतान करें।"),
        ("hi", "आपका ऑर्डर भेज दिया गया है और 17 दिसंबर को पहुंचेगा।"),
        ("hi", "आपकी केवाईसी पूरी है, आपको कुछ करने की आवश्यकता नहीं है।"),
        ("mr", "तुमच्या खात्यात ₹12,450 जमा झाले. उपलब्ध शिल्लक ₹38,210 आहे. ओटीपी कोणालाही देऊ नका."),
        ("mr", "तुमचे वीज बिल ₹1,240 आहे, अंतिम तारीख 20 डिसेंबर. अधिकृत अ‍ॅपमधून भरा."),
        ("mr", "तुमची ऑर्डर पाठवली आहे व 17 डिसेंबरला पोहोचेल."),
        ("mr", "तुमची केवायसी पूर्ण आहे, कोणतीही कारवाई आवश्यक नाही."),
    ]
    for lang, text in safe_train:
        train_rows.append(
            {
                "text": text,
                "label": "safe",
                "language": lang,
                "category": "legitimate",
                "pattern_id": "",
                "origin": "synthetic",
            }
        )
        train_rows.append(
            {
                "text": text + " Thank you.",
                "label": "safe",
                "language": lang,
                "category": "legitimate",
                "pattern_id": "",
                "origin": "synthetic",
            }
        )

    # Held-out evaluation set: DIFFERENT wording, never used in training.
    holdout_scam = [
        (
            "en",
            "URGENT: RBI officer here. An arrest warrant is out in your name. Stay on the video call, do not tell anyone, and transfer the security deposit now.",
        ),
        (
            "en",
            "Congratulations you won a free gift from our support page. Whatsapp us at 98xxxxxx10 and pay a small processing fee.",
        ),
        (
            "hi",
            "यह सीबीआई है, आपके खिलाफ गुन्हा दर्ज है। कॉल न काटें, किसी को न बताएं और सिक्योरिटी डिपॉजिट जमा करें।",
        ),
        ("mr", "ही पोलीस आहे, तुमच्याविरुद्ध अटक वॉरंट आहे. कोणालाही सांगू नका व सिक्युरिटी डिपॉझिट भरा."),
    ]
    holdout_safe = [
        (
            "en",
            "SBI alert: Rs 2,000 debited via UPI on 14-Dec. Ref 448120. Not you? Call 1800-xxxx from the official website.",
        ),
        ("en", "Your OTP is 771204. Never share this code. Valid for 10 minutes."),
        (
            "en",
            "Customer care: your refund of Rs 499 has been processed to the original payment method. No action needed.",
        ),
        (
            "en",
            "KYC update reminder: your KYC is already valid until 2028. Ignore if already completed.",
        ),
        ("en", "Your bank account statement for November is available in the official app."),
        ("en", "Urgent: your office meeting starts in 10 minutes. Please join."),
        ("hi", "आपका ओटीपी 771204 है। इसे किसी के साथ साझा न करें।"),
        ("hi", "ग्राहक सेवा: आपका ₹499 का रिफंड संसाधित हो गया है, किसी कार्रवाई की आवश्यकता नहीं।"),
        ("mr", "तुमचा ओटीपी 771204 आहे. हा कोड कोणालाही देऊ नका."),
        ("mr", "ग्राहक सेवा: तुमचा ₹499 चा रिफंड प्रक्रिया झाला आहे, कोणतीही कारवाई नको."),
    ]
    for lang, text in holdout_scam:
        holdout_rows.append(
            {
                "text": text,
                "label": "scam",
                "language": lang,
                "category": "holdout",
                "pattern_id": "",
                "origin": "synthetic",
            }
        )
    for lang, text in holdout_safe:
        holdout_rows.append(
            {
                "text": text,
                "label": "safe",
                "language": lang,
                "category": "holdout",
                "pattern_id": "",
                "origin": "synthetic",
            }
        )

    for path, rows in (
        (DATA / "synthetic" / "indian_scam_messages.csv", train_rows),
        (DATA / "synthetic" / "indian_holdout_eval.csv", holdout_rows),
    ):
        with path.open("w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(
                f, fieldnames=["text", "label", "language", "category", "pattern_id", "origin"]
            )
            w.writeheader()
            w.writerows(rows)

    print(f"taxonomy categories : {len(tax['categories'])}")
    print(f"scam patterns       : {len(PATTERNS)}")
    print(f"shared indicators   : {len(INDICATORS)}")
    print(
        f"brand domains       : {len(brands)} (with Tranco support where available: {sum(1 for b in brands if b['tranco_rank'])})"
    )
    print(f"synthetic train rows: {len(train_rows)}")
    print(f"holdout eval rows   : {len(holdout_rows)}")


if __name__ == "__main__":
    main()
