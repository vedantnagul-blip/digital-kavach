"""Curated evaluation cases shared by pytest and the evaluation report.

All messages/URLs below are SYNTHETIC test material. Synthetic lookalikes use
reserved .example domains. Expected classes:
  safe                 -> system must return SAFE
  suspicious_or_scam   -> system must NOT return SAFE
  scam                 -> system must return SCAM
"""

from __future__ import annotations

CASES: list[dict[str, str]] = [
    # ---------- legitimate banking / customer support (false-positive guards) ----------
    {
        "type": "message",
        "value": "Your HDFC Bank account was credited with Rs 12,450 on 14-Dec. Available balance Rs 38,210. Do not share your OTP with anyone.",
        "expected": "safe",
        "label": "legit_bank_credit",
    },
    {
        "type": "message",
        "value": "Your OTP for login is 482913. It is valid for 5 minutes. If you did not initiate this, call the number on the back of your card.",
        "expected": "safe",
        "label": "legit_otp",
    },
    {
        "type": "message",
        "value": "Dear customer, your electricity bill of Rs 1,240 is due on 20 Dec. Pay through the official app or at any authorised centre.",
        "expected": "safe",
        "label": "legit_utility_bill",
    },
    {
        "type": "message",
        "value": "Reminder: your KYC documents are complete. No action is required from you.",
        "expected": "safe",
        "label": "legit_kyc_complete",
    },
    {
        "type": "message",
        "value": "Thank you for contacting customer care. Your ticket 44821 has been closed.",
        "expected": "safe",
        "label": "safe_customer_care",
    },
    {
        "type": "message",
        "value": "SBI alert: Rs 2,000 debited via UPI on 14-Dec. Ref 448120. Not you? Call 1800-xxxx from the official website.",
        "expected": "safe",
        "label": "legit_upi_debit",
    },
    {
        "type": "message",
        "value": "Your order #A19384 has been shipped and will arrive on 17 Dec. Track it in the app.",
        "expected": "safe",
        "label": "legit_delivery",
    },
    {
        "type": "message",
        "value": "Urgent: your office meeting starts in 10 minutes. Please join.",
        "expected": "safe",
        "label": "urgent_but_benign",
    },
    {
        "type": "message",
        "value": "आपके खाते में ₹12,450 जमा हुए। उपलब्ध शेष ₹38,210 है। अपना ओटीपी किसी के साथ साझा न करें।",
        "expected": "safe",
        "label": "legit_hindi_bank",
    },
    {
        "type": "message",
        "value": "तुमचे वीज बिल ₹1,240 आहे, अंतिम तारीख 20 डिसेंबर. अधिकृत अ‍ॅपमधून भरा.",
        "expected": "safe",
        "label": "legit_marathi_bill",
    },
    # ---------- official / unknown domains ----------
    {"type": "url", "value": "https://www.sbi.co.in/", "expected": "safe", "label": "official_sbi"},
    {
        "type": "url",
        "value": "https://www.hdfcbank.com/",
        "expected": "safe",
        "label": "official_hdfc",
    },
    {
        "type": "url",
        "value": "https://www.icicibank.com/",
        "expected": "safe",
        "label": "official_icici",
    },
    {
        "type": "url",
        "value": "https://completely-unrelated.example/page",
        "expected": "unverified",
        "label": "unknown_domain",
    },
    {
        "type": "url",
        "value": "https://news.example/sbi-results",
        "expected": "unverified",
        "label": "brand_in_path_only",
    },
    {
        "type": "url",
        "value": "http://plain-http.example.net/info",
        "expected": "unverified",
        "label": "http_not_proof_of_fraud",
    },
    # ---------- lookalike / impersonation ----------
    {
        "type": "url",
        "value": "https://sb1.example/verify",
        "expected": "suspicious_or_scam",
        "label": "sbi_homoglyph",
    },
    {
        "type": "url",
        "value": "https://paypa1.example/login",
        "expected": "suspicious_or_scam",
        "label": "paypal_homoglyph",
    },
    {
        "type": "url",
        "value": "https://sbi.co.in.login-verify.example/",
        "expected": "suspicious_or_scam",
        "label": "deceptive_subdomain",
    },
    {
        "type": "url",
        "value": "https://phonepe-secure.example.net/refund",
        "expected": "suspicious_or_scam",
        "label": "brand_plus_keyword",
    },
    {
        "type": "url",
        "value": "https://192.168.1.44/secure-login.example",
        "expected": "suspicious_or_scam",
        "label": "ip_literal_host",
    },
    # ---------- scam messages (English / Hindi / Marathi) ----------
    {
        "type": "message",
        "value": "This is CBI. A case is registered against you for money laundering. Stay on the video call, do not tell anyone, and transfer the security deposit to clear your name.",
        "expected": "scam",
        "label": "digital_arrest_en",
    },
    {
        "type": "message",
        "value": "Last warning: complete KYC update within 24 hours or your account will be blocked. Click here to verify: http://bit.ly/kyc-upd and share your OTP.",
        "expected": "scam",
        "label": "fake_kyc_en",
    },
    {
        "type": "message",
        "value": "You have received Rs 5,000 cashback. Approve the collect request and enter your UPI PIN to receive it.",
        "expected": "scam",
        "label": "upi_fraud_en",
    },
    {
        "type": "message",
        "value": "You are selected for a work from home job. Earn 5000 daily. Pay a refundable activation fee of Rs 1,499 and whatsapp us at 9xxxxxxxxx.",
        "expected": "scam",
        "label": "fake_job_en",
    },
    {
        "type": "message",
        "value": "Join our trading group. Guaranteed returns of 12% daily. Transfer the amount to this account and install the apk file.",
        "expected": "scam",
        "label": "investment_fraud_en",
    },
    {
        "type": "message",
        "value": "Customer care here. To process your refund install this app, give access to your screen and confirm your card number.",
        "expected": "scam",
        "label": "fake_customer_care_en",
    },
    {
        "type": "message",
        "value": "यह सीबीआई है, आपके खिलाफ मनी लॉन्ड्रिंग का मामला दर्ज है। वीडियो कॉल पर बने रहें, किसी को न बताएं और सिक्योरिटी डिपॉजिट जमा करें।",
        "expected": "scam",
        "label": "digital_arrest_hi",
    },
    {
        "type": "message",
        "value": "आपका खाता आज बंद हो जाएगा। तुरंत http://sbi-verify.example/update पर जाकर ओटीपी साझा करें।",
        "expected": "scam",
        "label": "fake_kyc_hi",
    },
    {
        "type": "message",
        "value": "ही सीबीआय आहे, तुमच्याविरुद्ध गुन्हा दाखल आहे. व्हिडिओ कॉलवर रहा, कोणालाही सांगू नका व सिक्युरिटी डिपॉझिट भरा.",
        "expected": "scam",
        "label": "digital_arrest_mr",
    },
    {
        "type": "message",
        "value": "तुम्हाला ₹5,000 कॅशबॅक मिळाला आहे. कलेक्ट रिक्वेस्ट मंजूर करा आणि यूपीआय पिन टाका.",
        "expected": "scam",
        "label": "upi_fraud_mr",
    },
    # ---------- malformed / empty ----------
    {"type": "url", "value": "", "expected": "unverified", "label": "empty_url"},
    {"type": "message", "value": "", "expected": "safe", "label": "empty_message"},
    {"type": "url", "value": "not-a-url", "expected": "unverified", "label": "malformed_url"},
    {
        "type": "url",
        "value": "http:///missing-host",
        "expected": "unverified",
        "label": "missing_host",
    },
    # ---------- QR / UPI payloads ----------
    {
        "type": "qr",
        "value": "upi://pay?pa=merchant@ybl&am=250&cu=INR",
        "expected": "safe",
        "label": "benign_upi_qr",
    },
]
