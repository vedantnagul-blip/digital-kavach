"""Exact regression cases reported by the project owner on 2026-12-24.

These are user-provided examples, not independent benchmark data. Risky examples
must never be silently classified SAFE; benign controls must remain SAFE.
"""
import pytest

from detection.risk_engine import RiskEngine


CASES = [
    (
        "hdfc_identity_verification_link",
        "ALERT: Your HDFC debit card transaction of Rs. 14,500 is under review. Verify your identity immediately to prevent account suspension: https://hdfc-security-login.net",
        "non_safe",
    ),
    (
        "benign_bank_transaction_reference",
        "Dear customer, a transaction reference TXN-847291 has been generated for your account. If you do not recognise this activity, please contact your bank using its official customer support number.",
        "safe",
    ),
    (
        "upi_refund_collect_request",
        "You have received a UPI payment request of Rs. 9,999. Approve the request in your UPI application to receive your refund.",
        "non_safe",
    ),
    (
        "parcel_address_update_link",
        "Your parcel delivery could not be completed because the address is incomplete. Update your delivery details here: https://delivery-update.example/track",
        "non_safe",
    ),
    (
        "otp_disclosure_to_support",
        "Your account verification is pending. Our support executive will call you shortly. Share the OTP received on your registered mobile number to complete verification.",
        "non_safe",
    ),
    (
        "hinglish_kyc_block_threat_link",
        "Sir aapka bank account KYC pending hai. Aaj update nahi kiya toh account temporarily block ho sakta hai. Verification ke liye link open karein: https://bank-kyc-check.example",
        "non_safe",
    ),
    (
        "benign_dbms_practical_notice",
        "Tomorrow's DBMS practical examination will begin at 10:00 AM. Students should bring their journals and college identity cards.",
        "safe",
    ),
    (
        "benign_bank_statement_app_notice",
        "Your account statement for November is now available through your bank's official mobile application. Please log in through the application to view it.",
        "safe",
    ),
]


@pytest.fixture(scope="module")
def engine():
    return RiskEngine(log_predictions=False)


@pytest.mark.parametrize("label,message,expected", CASES, ids=[c[0] for c in CASES])
def test_user_reported_eight_message_regressions(engine, label, message, expected):
    result = engine.scan_message(message)
    if expected == "safe":
        assert result.verdict == "SAFE", (
            f"{label}: expected SAFE, got {result.verdict} "
            f"({result.risk_score}) {result.matched_indicators}"
        )
    else:
        assert result.verdict in {"SUSPICIOUS", "SCAM"}, (
            f"{label}: high-risk example was incorrectly SAFE "
            f"({result.risk_score}) {result.matched_indicators}"
        )
