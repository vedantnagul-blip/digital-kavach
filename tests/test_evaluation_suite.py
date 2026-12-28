"""Deterministic end-to-end regression evaluation for the offline risk engine.

The bundled cases are synthetic/curated regression examples, not a representative
real-world benchmark. This suite reports binary scam-vs-safe metrics and separately
enforces the expected three-way verdict for each labelled case.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest

from detection.risk_engine import RiskEngine
from models.evaluation.metrics import compute_metrics
from tests.eval_cases import CASES

EXTRA_CASES = [
    # Hinglish scams: multiple behaviours, not isolated keywords.
    {
        "type": "message",
        "value": "SBI se bol raha hoon, aapka account block ho jayega. KYC update karo, link kholo aur OTP share karo.",
        "expected": "scam",
        "label": "hinglish_fake_kyc",
    },
    {
        "type": "message",
        "value": "Aapko cashback mila hai. Paise receive karne ke liye UPI PIN daalo aur collect request approve karo.",
        "expected": "scam",
        "label": "hinglish_upi_collect",
    },
    {
        "type": "message",
        "value": "This is CBI. Aapke khilaf case registered hai. Stay on the video call, do not tell anyone, and transfer the security deposit to clear your name.",
        "expected": "scam",
        "label": "hinglish_authority_coercion",
    },
    # Benign hard negatives: risk vocabulary without a request to disclose/pay.
    {
        "type": "message",
        "value": "Aaj KYC status check kiya; documents complete hain. OTP kisi ko mat dena aur payment ki zaroorat nahi hai.",
        "expected": "safe",
        "label": "hinglish_benign_kyc",
    },
    {
        "type": "message",
        "value": "Your bank app shows a payment received. I will verify the transaction in the official app; no OTP or PIN is needed.",
        "expected": "safe",
        "label": "benign_payment_context",
    },
    # Cross-input handling.
    {
        "type": "qr",
        "value": "upi://pay?pa=localshop@ybl&am=125&cu=INR",
        "expected": "safe",
        "label": "upi_qr_payment_intent",
    },
]


@pytest.fixture(scope="module")
def engine() -> RiskEngine:
    return RiskEngine(log_predictions=False)


@pytest.mark.parametrize("case", CASES + EXTRA_CASES, ids=lambda c: c["label"])
def test_curated_end_to_end_regression_cases(engine: RiskEngine, case: dict[str, str]) -> None:
    result = engine.scan(case["value"], case["type"])
    if case["expected"] == "safe":
        assert result.verdict == "SAFE", (
            f"{case['label']}: expected SAFE, got {result.verdict} "
            f"({result.risk_score}) {result.matched_indicators}"
        )
    elif case["expected"] == "scam":
        assert result.verdict == "SCAM", (
            f"{case['label']}: expected SCAM, got {result.verdict} "
            f"({result.risk_score}) {result.matched_indicators}"
        )
    elif case["expected"] == "unverified":
        assert result.verdict == "UNVERIFIED", (
            f"{case['label']}: expected UNVERIFIED, got {result.verdict}"
        )
    else:
        assert result.verdict in {"SUSPICIOUS", "SCAM"}, (
            f"{case['label']}: expected non-SAFE, got {result.verdict}"
        )


def test_curated_suite_metrics_are_computed_from_engine_outputs(engine: RiskEngine) -> None:
    cases = CASES + EXTRA_CASES
    y_true: list[int] = []
    y_pred: list[int] = []
    for case in cases:
        result = engine.scan(case["value"], case["type"])
        y_true.append(0 if case["expected"] == "safe" else 1)
        y_pred.append(1 if result.verdict in {"SUSPICIOUS", "SCAM"} else 0)

    metrics = compute_metrics(y_true, y_pred)
    assert metrics["support"] == len(cases)
    assert metrics["tn"] + metrics["fp"] + metrics["fn"] + metrics["tp"] == len(cases)
    # This is a regression corpus check, not a claim about population accuracy.
    assert metrics["false_positive_rate"] == 0.0, metrics
