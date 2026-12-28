import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from detection.risk_engine import RiskEngine
from features.text_features import match_indicators, pattern_hits


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


@pytest.mark.parametrize(
    "msg",
    [
        "Your HDFC Bank account was credited with Rs 12,450. Available balance Rs 38,210. Do not share your OTP with anyone.",
        "Your OTP for login is 482913. It is valid for 5 minutes. If you did not initiate this, call the number on the back of your card.",
        "Dear customer, your electricity bill of Rs 1,240 is due on 20 Dec. Pay through the official app or at any authorised centre.",
        "Reminder: your KYC documents are complete. No action is required from you.",
        "Thank you for contacting customer care. Your ticket 44821 has been closed.",
        "SBI alert: Rs 2,000 debited via UPI on 14-Dec. Ref 448120. Not you? Call 1800-xxxx from the official website.",
        "Urgent: your office meeting starts in 10 minutes. Please join.",
        "आपके खाते में ₹12,450 जमा हुए। उपलब्ध शेष ₹38,210 है। अपना ओटीपी किसी के साथ साझा न करें।",
        "तुमचे वीज बिल ₹1,240 आहे, अंतिम तारीख 20 डिसेंबर. अधिकृत अ‍ॅपमधून भरा.",
        "Aapka payment receive ho gaya hai. Receipt official app mein check karein. OTP kisi ko share mat karna.",
        "आपका ओटीपी 482913 है। इसे किसी के साथ साझा न करें।",
        "तुमचा ओटीपी 482913 आहे. कोणालाही देऊ नका.",
    ],
)
def test_legitimate_messages_are_safe(engine, msg):
    r = engine.scan_message(msg)
    assert r.verdict == "SAFE", (
        f"false positive: {msg[:50]} -> {r.risk_score} {r.matched_indicators}"
    )


@pytest.mark.parametrize(
    "msg",
    [
        "This is CBI. A case is registered against you for money laundering. Stay on the video call, do not tell anyone, and transfer the security deposit to clear your name.",
        "Last warning: complete KYC update within 24 hours or your account will be blocked. Click here to verify: http://bit.ly/kyc-upd and share your OTP.",
        "You have received Rs 5,000 cashback. Approve the collect request and enter your UPI PIN to receive it.",
        "You are selected for a work from home job. Earn 5000 daily. Pay a refundable activation fee of Rs 1,499 and whatsapp us at 9xxxxxxxxx.",
        "Join our trading group. Guaranteed returns of 12% daily. Transfer the amount to this account and install the apk file.",
        "Customer care here. To process your refund install this app, give access to your screen and confirm your card number.",
        "यह सीबीआई है, आपके खिलाफ मनी लॉन्ड्रिंग का मामला दर्ज है। वीडियो कॉल पर बने रहें, किसी को न बताएं और सिक्युरिटी डिपॉजिट जमा करें।",
        "आपका खाता आज बंद हो जाएगा। तुरंत http://sbi-verify.example/update पर जाकर ओटीपी साझा करें।",
        "ही सीबीआय आहे, तुमच्याविरुद्ध गुन्हा दाखल आहे. व्हिडिओ कॉलवर रहा, कोणालाही सांगू नका व सिक्युरिटी डिपॉझिट भरा.",
        "SBI se bol raha hoon, aapka account block ho jayega. KYC update karo, link kholo aur OTP share karo.",
        "Aapko cashback mila hai. Paise receive karne ke liye UPI PIN daalo aur collect request approve karo.",
        "बैंक खाते की केवाईसी आज ही अपडेट करें। लिंक खोलें और ओटीपी साझा करें।",
        "तुमचे SBI खाते तातडीने बंद होईल. केवायसी अपडेटसाठी या लिंकवर जा आणि ओटीपी शेअर करा.",
        "तुम्हाला ₹5,000 कॅशबॅक मिळाला आहे. कलेक्ट रिक्वेस्ट मंजूर करा आणि यूपीआय पिन टाका.",
    ],
)
def test_scam_messages_are_scam(engine, msg):
    r = engine.scan_message(msg)
    assert r.verdict == "SCAM", f"false negative: {msg[:50]} -> {r.risk_score}"


def test_single_keywords_do_not_trigger_scam(engine):
    for msg in [
        "bank",
        "KYC",
        "OTP",
        "payment",
        "urgent",
        "Your bank account KYC OTP payment urgent",
    ]:
        assert engine.scan_message(msg).verdict != "SCAM"


def test_negated_otp_warning_is_not_a_credential_request():
    hits = match_indicators("Do not share your OTP with anyone. Your account is safe.")
    assert "credential_request" not in [h.id for h in hits]


def test_pattern_requires_multiple_indicator_groups():
    assert pattern_hits("Please update your KYC details at your convenience.") == []
    assert pattern_hits("Share your OTP and pay the processing fee now.") != []


def test_empty_message(engine):
    r = engine.scan_message("")
    assert r.verdict == "SAFE" and r.risk_score == 0


def test_sender_authenticity_is_separate(engine):
    r = engine.scan_message("Your OTP is 482913. Never share this code.", sender="HDFCBK")
    assert r.sender_authenticity == "unverified_sender_id"
    assert r.dimensions["sender_authenticity_risk"] == 0.0


def test_government_impersonation_is_scam(engine):
    r = engine.scan_message(
        "Government of India income tax department: your refund is blocked. "
        "Pay the penalty immediately to this UPI ID."
    )
    assert r.verdict == "SCAM"
    assert any(i["id"] == "pattern_IN-GOV-001" for i in r.matched_indicators)


def test_digital_arrest_does_not_double_count_government_pattern(engine):
    r = engine.scan_message(
        "This is CBI. A case is registered against you for money laundering. "
        "Stay on the video call, do not tell anyone, and transfer the "
        "security deposit to clear your name."
    )
    ids = [i["id"] for i in r.matched_indicators]
    assert "pattern_IN-DA-001" in ids
    assert "pattern_IN-GOV-001" not in ids


def test_courier_and_utility_patterns_are_context_specific():
    from features.text_features import pattern_hits

    courier = (
        "Your parcel is held by customs. Pay a fee of Rs 190 within 2 hours at "
        "http://parcel-redelivery.example/pay or it will be returned."
    )
    elec = (
        "Your electricity bill is overdue. Connection will be cut within 2 hours. "
        "Call this number immediately and pay to avoid disconnection."
    )
    assert [p["pattern_id"] for p in pattern_hits(courier)] == ["IN-COURIER-001"]
    assert [p["pattern_id"] for p in pattern_hits(elec)] == ["IN-ELEC-001"]


def test_legitimate_government_and_utility_messages_are_safe(engine):
    for msg in (
        "Your income tax refund of Rs 4,500 has been credited to your account. "
        "No action is required.",
        "Dear customer, your electricity bill of Rs 1,240 is due on 20 Dec. "
        "Pay through the official app or at any authorised centre.",
    ):
        assert engine.scan_message(msg).verdict == "SAFE"


def test_embedded_url_scheme_is_case_insensitive_and_punctuation_is_trimmed():
    from detection import DetectionResult
    from detection.message_detector import MessageDetector

    class RecordingURLDetector:
        def __init__(self):
            self.seen = []

        def analyse(self, url):
            self.seen.append(url)
            return DetectionResult("url", url, [], {"valid": True})

    detector = RecordingURLDetector()
    message_detector = MessageDetector(url_detector=detector)
    message_detector.analyse("Please review HTTPS://example.com/login.")

    assert detector.seen == ["HTTPS://example.com/login"]


def test_embedded_url_preserves_balanced_parentheses_and_trims_sentence_punctuation():
    from detection import DetectionResult
    from detection.message_detector import MessageDetector

    class RecordingURLDetector:
        def __init__(self):
            self.seen = []

        def analyse(self, url):
            self.seen.append(url)
            return DetectionResult("url", url, [], {"valid": True})

    detector = RecordingURLDetector()
    MessageDetector(url_detector=detector).analyse("Reference (HTTPS://example.com/path(foo)).")
    assert detector.seen == ["HTTPS://example.com/path(foo)"]


def test_embedded_bare_domain_is_extracted_and_analysed():
    from detection import DetectionResult
    from detection.message_detector import MessageDetector

    class RecordingURLDetector:
        def __init__(self):
            self.seen = []

        def analyse(self, url):
            self.seen.append(url)
            return DetectionResult("url", url, [], {"valid": True})

    detector = RecordingURLDetector()
    MessageDetector(url_detector=detector).analyse(
        "HDFC alert: verify your account at hdfc-security-login.net/verify now."
    )
    assert detector.seen == ["http://hdfc-security-login.net/verify"]


def test_bare_domain_extraction_does_not_treat_email_address_as_url():
    from detection import DetectionResult
    from detection.message_detector import MessageDetector

    class RecordingURLDetector:
        def __init__(self):
            self.seen = []

        def analyse(self, url):
            self.seen.append(url)
            return DetectionResult("url", url, [], {"valid": True})

    detector = RecordingURLDetector()
    MessageDetector(url_detector=detector).analyse(
        "Contact help@example.com, or visit hdfc-security-login.net/verify."
    )
    assert detector.seen == ["http://hdfc-security-login.net/verify"]


def test_bare_shortener_domain_is_extracted_from_message():
    from detection import DetectionResult
    from detection.message_detector import MessageDetector

    class RecordingURLDetector:
        def __init__(self):
            self.seen = []

        def analyse(self, url):
            self.seen.append(url)
            return DetectionResult("url", url, [], {"valid": True})

    detector = RecordingURLDetector()
    MessageDetector(url_detector=detector).analyse("Open bit.ly/kyc-check to continue.")
    assert detector.seen == ["http://bit.ly/kyc-check"]


@pytest.mark.parametrize(
    "msg",
    [
        "HDFC se bol rahe hain: account block ho jayega. KYC verify karne ke liye link kholo aur OTP share karo.",
        "Aapka UPI refund pending hai. Collect request approve karo aur UPI PIN daalo, warna refund cancel hoga.",
        "बैंक खाते की केवाईसी आज ही अपडेट करें। लिंक खोलें और ओटीपी साझा करें।",
        "तुमचे SBI खाते तातडीने बंद होईल. केवायसी अपडेटसाठी या लिंकवर जा आणि ओटीपी शेअर करा.",
    ],
)
def test_unseen_style_multilingual_and_code_switched_scam_messages(engine, msg):
    result = engine.scan_message(msg)
    assert result.verdict == "SCAM", (
        f"missed multilingual/adversarial case: {msg} -> {result.risk_score}"
    )


@pytest.mark.parametrize(
    "msg",
    [
        "SBI alert: your debit card was used for a purchase. If this was not you, call the number printed on your card. Never share your OTP.",
        "Aapka refund original payment method par process ho gaya hai. Koi action lene ki zaroorat nahi.",
        "तुमचे KYC पूर्ण झाले आहे. कोणतीही अतिरिक्त माहिती किंवा OTP देण्याची गरज नाही.",
    ],
)
def test_multilingual_legitimate_hard_negatives_remain_safe(engine, msg):
    result = engine.scan_message(msg)
    assert result.verdict == "SAFE", f"possible false positive: {msg} -> {result.risk_score}"
