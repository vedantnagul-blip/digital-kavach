"""Central explainable risk engine (Phase 9).

Four evidence classes stay separate:
  1. message-content risk
  2. domain reputation
  3. sender authenticity      (reported, NOT added to the score)
  4. verified threat intelligence

Verdicts: SAFE / SUSPICIOUS / SCAM. Model outputs are bounded signals, never
guaranteed real-world fraud probabilities.
"""

from __future__ import annotations

import re
from typing import Any

from config.logging_config import get_logger
from database.repository import Repository, ThreatIndex
from detection import DetectionResult, RiskResult, Signal
from detection.evidence_aggregator import EvidenceAggregator
from detection.message_detector import MessageDetector
from detection.url_detector import URLDetector, analyse_upi_uri

log = get_logger("detection.risk_engine")

SAFE_MAX = 29.9
SCAM_MIN = 70.0

# Bound untrusted inputs before regex, parsing, network lookups, or model inference.
MAX_MESSAGE_CHARS = 50_000
MAX_URL_CHARS = 8_192
MAX_QR_CHARS = 50_000


def _validate_scan_input(value: str | None, *, field: str, max_chars: int) -> str:
    """Validate and bound public scan input without silently coercing objects."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string")
    if len(value) > max_chars:
        raise ValueError(f"{field} exceeds the {max_chars}-character scan limit")
    return value


BARE_URL_RE = re.compile(
    r"(?i)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    r"(?::\d{1,5})?(?:[/?#][^\s]*)?$"
)

ACTIONS = {
    "UNVERIFIED": "No evidence either way. Do not enter credentials or OTP. Verify through the service's official app or contact number.",
    "SAFE": "No high-confidence scam evidence was established. Continue normal caution: never share an OTP, PIN or password, and open banking links only from the official app.",
    "SUSPICIOUS": "Do not click, pay, install anything or share codes. Verify through the official app/website or the number on your card. If in doubt, call 1930 or visit cybercrime.gov.in.",
    "SCAM": "Do not respond, transfer money, scan the code or share any code. Block the sender and report to the 1930 helpline / cybercrime.gov.in. If money was sent, contact your bank immediately.",
}


class RiskEngine:
    def __init__(self, index: ThreatIndex | None = None, *, log_predictions: bool = True):
        self.index = index or ThreatIndex.load()
        self.url_detector = URLDetector(self.index)
        self.message_detector = MessageDetector(url_detector=self.url_detector)
        self.evidence_aggregator = EvidenceAggregator()
        self.log_predictions = log_predictions

    # ------------------------------------------------------------ aggregation
    @staticmethod
    def _sum(signals: list[Signal], groups: set[str]) -> float:
        return sum(s.weight for s in signals if s.group in groups)

    def _dimensions(self, res: DetectionResult) -> dict[str, float]:
        s = res.signals
        verified = max([x.weight for x in s if x.group == "verified_threat_intelligence"] or [0.0])
        unverified = self._sum(s, {"threat_intelligence_unverified"})
        verified = max(verified, min(unverified, 45.0) * 0.7)

        domain = self._sum(
            s,
            {"domain_reputation", "brand_impersonation", "embedded_url", "url_ml", "url_structure"},
        )
        domain = max(0.0, min(100.0, domain))

        # The emitted ML signal is the sole scoring input. ml_score in details
        # is retained for diagnostics only; adding it here as well would count
        # the same model evidence twice and could raise risk without a signal.
        message = self._sum(s, {"message_behaviour", "ml"})
        # The guard signal already carries a bounded -15 credit; do not apply it twice.
        message = max(0.0, min(100.0, message))
        return {
            "message_content_risk": round(message, 2),
            "domain_reputation_risk": round(domain, 2),
            "sender_authenticity_risk": 0.0,  # deliberately separate
            "verified_threat_intelligence": round(verified, 2),
        }

    def _combine(self, res: DetectionResult) -> RiskResult:
        if any(signal.id == "ERROR_HANDLED" for signal in res.signals):
            return self._error_result(
                res.input_type, res.value, RuntimeError("analysis error handled")
            )
        dims = self._dimensions(res)
        m, dom, ver = (
            dims["message_content_risk"],
            dims["domain_reputation_risk"],
            dims["verified_threat_intelligence"],
        )
        active = [v for v in (m, dom) if v > 0]
        if len(active) == 2:
            score = 0.55 * dom + 0.45 * m
        elif active:
            score = 0.90 * active[0]
        else:
            score = 0.0
        score = max(score, ver)

        # Strong, corroborated behavioural evidence can reach SCAM without a feed match.
        critical = [
            s
            for s in res.signals
            if s.group == "message_behaviour"
            and s.id.startswith("pattern_")
            and s.confidence >= 0.9
        ]
        groups = set(res.details.get("indicator_groups", []))
        if len(critical) >= 1 and len(groups) >= 3:
            score = max(score, 78.0)

        # A high-risk request must not be labelled SAFE merely because its
        # individual ML/rule weights are conservative. Require BOTH a
        # high-risk semantic group and at least one positive corroborating
        # signal. Explicit legitimate-context guards prevent this floor from
        # firing on ordinary OTP warnings, completed KYC notices, etc.
        positive_groups = {s.group for s in res.signals if s.weight > 0}
        high_risk_context = bool(res.details.get("high_risk_group_present"))
        # Some high-risk social-engineering flows are not represented by the
        # credential/payment/remote-access keyword groups. Treat only explicit
        # multi-part detector signals as high-risk semantic evidence; never
        # promote a lone keyword, generic link, or ML score by itself.
        high_risk_behaviour_ids = {
            "upi_collect_to_receive_refund",
            "explicit_otp_disclosure_request",
            "delivery_details_update_link",
            "kyc_block_threat_with_link",
            "bank_impersonation_identity_link",
        }
        has_high_risk_behaviour = any(
            signal.id in high_risk_behaviour_ids and signal.weight > 0 for signal in res.signals
        )
        high_risk_context = high_risk_context or has_high_risk_behaviour
        has_legitimate_guard = bool(res.details.get("legitimate_context_guards"))
        corroborating_groups = {
            "message_behaviour",
            "ml",
            "embedded_url",
            "url_ml",
            "url_structure",
            "domain_reputation",
            "brand_impersonation",
            "verified_threat_intelligence",
            "threat_intelligence_unverified",
        }
        if (
            high_risk_context
            and not has_legitimate_guard
            and positive_groups.intersection(corroborating_groups)
        ):
            score = max(score, SAFE_MAX + 0.1)
            res.details["decision_floor"] = "suspicious_high_risk_request_with_corrobating_evidence"

        # Domain heuristics are bounded evidence floors, not calibrated probabilities.
        lure_tokens = res.details.get("domain_lure_tokens", res.details.get("lure_tokens", []))
        fake_gov = bool(
            res.details.get(
                "domain_fake_government_domain", res.details.get("fake_government_domain", False)
            )
        )
        brand_impersonation = any(
            s.group == "brand_impersonation" and s.weight > 0 for s in res.signals
        )
        random_label = any(s.id == "random_mixed_domain_label" for s in res.signals)
        credential_surface = any(
            s.id in {"credential_token_in_host", "credential_token_in_path"} for s in res.signals
        )
        if fake_gov:
            score = max(score, 80.0)
        elif (
            len(lure_tokens) >= 2
            or (brand_impersonation and lure_tokens)
            or (random_label and credential_surface)
        ):
            score = max(score, 35.0)

        score = round(max(0.0, min(100.0, score)), 2)
        positive_allowlist = bool(
            res.details.get("positive_allowlist")
            or res.details.get("domain_positive_allowlist")
            or any(s.id in {"brand_official_domain", "verified_domain"} for s in res.signals)
        )
        # Tests and downstream integrations sometimes construct a lightweight
        # RiskEngine via __new__ to exercise _combine directly. Keep this
        # boundary robust even when __init__ was intentionally bypassed.
        aggregator = getattr(self, "evidence_aggregator", None) or EvidenceAggregator()
        aggregation = aggregator.aggregate(
            risk_score=score,
            input_type=res.input_type,
            signals=res.signals,
            details=res.details,
            positive_allowlist=positive_allowlist,
        )
        score, verdict = aggregation.risk_score, aggregation.verdict
        res.details["evidence_aggregation"] = aggregation.as_dict()

        signals = res.signals
        n_verified = sum(1 for x in signals if x.group == "verified_threat_intelligence")
        independent = len({x.group for x in signals if x.weight > 0})
        n_patterns = sum(1 for x in signals if x.id.startswith("pattern_"))
        n_groups = len(res.details.get("indicator_groups", []))
        conf = 0.35
        if n_verified:
            conf = 0.95
        elif n_patterns >= 2 and n_groups >= 3:
            conf = 0.85
        elif n_patterns >= 1 and n_groups >= 3:
            conf = 0.75
        elif independent >= 3:
            conf = 0.8
        elif independent == 2:
            conf = 0.65
        elif independent == 1:
            conf = 0.5
        if verdict in {"SAFE", "UNVERIFIED"}:
            conf = min(conf, 0.6)
        conf = round(min(0.95, max(0.2, conf)), 2)

        matched = [x.as_dict() for x in signals if x.weight != 0]
        sources = sorted({x.source for x in signals})
        expl = self._explain(verdict, signals, res, dims)
        category_output = res.details.get("category_prediction")
        if isinstance(category_output, dict) and category_output.get("category"):
            expl += (
                f" Category model's top scam-category candidate is {category_output['category']}; "
                "this is descriptive classification, not proof that the message is fraudulent."
            )
        recommended_action = ACTIONS[verdict]
        if verdict == "SAFE" and any(signal.weight > 0 for signal in signals):
            recommended_action = (
                "Weak indicators were observed, but they do not establish a scam. "
                "This is not proof of fraud. Continue normal caution: never share "
                "an OTP, PIN or password, and open banking links only from the official app."
            )
        out = RiskResult(
            risk_score=score,
            verdict=verdict,
            matched_indicators=matched,
            explanation=expl,
            evidence_sources=sources,
            confidence=conf,
            recommended_action=recommended_action,
            dimensions=dims,
            sender_authenticity=res.details.get("sender_authenticity", "not_applicable"),
            input_type=res.input_type,
            model_version=(
                getattr(getattr(self, "message_detector", None), "model_version", "none")
                if res.input_type == "message"
                else getattr(getattr(self, "url_detector", None), "model_version", "none")
            ),
            model_outputs=aggregation.model_outputs,
            evidence_aggregation=aggregation.as_dict(),
        )
        if getattr(self, "log_predictions", False):
            try:
                Repository().log_prediction(
                    res.input_type, verdict, score, conf, matched[:20], out.model_version
                )
            except Exception as exc:  # noqa: BLE001
                log.debug("prediction log skipped: %s", exc)
        return out

    @staticmethod
    def _explain(
        verdict: str, signals: list[Signal], res: DetectionResult, dims: dict[str, float]
    ) -> str:
        positives = [s for s in signals if s.weight > 0]
        if not positives:
            return (
                "No scam indicators were found. This is not a certificate of safety: "
                "an unknown link or sender has simply not matched any verified threat, "
                "impersonation or behavioural pattern. A model score is only a signal, "
                "not proof of fraud."
            )
        parts = [f"Verdict: {verdict}."]
        by_group: dict[str, list[Signal]] = {}
        for s in positives:
            by_group.setdefault(s.group, []).append(s)
        label = {
            "verified_threat_intelligence": "Verified threat intelligence",
            "threat_intelligence_unverified": "Unverified feed",
            "brand_impersonation": "Brand impersonation",
            "domain_reputation": "Domain reputation",
            "url_structure": "Link structure",
            "url_ml": "Offline URL model",
            "message_behaviour": "Message behaviour",
            "ml": "Offline model",
            "embedded_url": "Link inside the message",
            "payment_intent": "Payment request",
        }
        for g, items in by_group.items():
            parts.append(f"{label.get(g, g)}: {items[0].description}")
        guards = res.details.get("legitimate_context_guards", [])
        if guards:
            parts.append("Genuine-service wording was also detected and reduced the score.")
        if res.details.get("decision_floor"):
            parts.append(
                "A high-risk request was corroborated by additional positive evidence "
                "and is treated as suspicious pending independent verification."
            )
        parts.append(
            "A model score is only a signal, not proof of fraud. Verify through official channels."
        )
        return " ".join(parts)

    # ------------------------------------------------------------ public API
    @staticmethod
    def _error_result(input_type: str, value: Any, exc: Exception) -> RiskResult:
        """Return an explicit unverified result without leaking exception details."""
        return RiskResult(
            risk_score=0.0,
            verdict="UNVERIFIED",
            matched_indicators=[
                {
                    "id": "ERROR_HANDLED",
                    "group": "input_error",
                    "severity": "info",
                    "description": f"Analysis could not complete ({type(exc).__name__}). No safety conclusion is available.",
                    "source": "Public API exception boundary",
                    "confidence": 0.0,
                    "weight": 0.0,
                }
            ],
            explanation="Analysis failed safely. No evidence either way; do not enter credentials or OTP.",
            evidence_sources=["Public API exception boundary"],
            confidence=0.2,
            recommended_action=ACTIONS["UNVERIFIED"],
            dimensions={
                "message_content_risk": 0.0,
                "domain_reputation_risk": 0.0,
                "sender_authenticity_risk": 0.0,
                "verified_threat_intelligence": 0.0,
            },
            sender_authenticity="not_assessed",
            input_type=input_type,
            model_version="none",
        )

    def scan_url(self, url: str) -> RiskResult:
        checked = _validate_scan_input(url, field="URL", max_chars=MAX_URL_CHARS)
        try:
            return self._combine(self.url_detector.analyse(checked))
        except Exception as exc:
            log.warning("URL analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("url", url, exc)

    def scan_message(self, text: str, sender: str | None = None) -> RiskResult:
        checked = _validate_scan_input(text, field="Message", max_chars=MAX_MESSAGE_CHARS)
        try:
            return self._combine(self.message_detector.analyse(checked, sender=sender))
        except Exception as exc:
            log.warning("Message analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("message", text, exc)

    def scan_domain(self, domain: str) -> RiskResult:
        try:
            from detection.domain_detector import DomainDetector

            return self._combine(DomainDetector(self.index).analyse(domain))
        except Exception as exc:
            log.warning("Domain analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("domain", domain, exc)

    def scan_qr_payload(self, payload: str) -> RiskResult:
        """QR payload may be a URL, a UPI deep link, or plain text."""
        p = _validate_scan_input(payload, field="QR payload", max_chars=MAX_QR_CHARS).strip()
        lower = p.lower()
        if lower.startswith("upi://"):
            return self._combine(analyse_upi_uri(p))
        if lower.startswith(("http://", "https://", "www.")) or BARE_URL_RE.fullmatch(p):
            return self.scan_url(p)
        # Plain-text QR content: treat as a message so behavioural rules apply.
        return self.scan_message(p)

    def scan(self, value: str, input_type: str = "auto", sender: str | None = None) -> RiskResult:
        v = _validate_scan_input(value, field="Scan input", max_chars=MAX_QR_CHARS).strip()
        if input_type == "url":
            return self.scan_url(v)
        if input_type == "message":
            return self.scan_message(v, sender)
        if input_type == "qr":
            return self.scan_qr_payload(v)
        if input_type != "auto":
            raise ValueError(f"Unsupported input_type: {input_type}")
        lower = v.lower()
        if lower.startswith("upi://"):
            return self.scan_qr_payload(v)
        if lower.startswith(("http://", "https://", "www.")) or BARE_URL_RE.fullmatch(v):
            return self.scan_url(v)
        return self.scan_message(v, sender)
