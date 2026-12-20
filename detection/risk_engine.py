"""Central explainable risk engine (Phase 9).

Four evidence classes stay separate:
  1. message-content risk
  2. domain reputation
  3. sender authenticity      (reported, NOT added to the score)
  4. verified threat intelligence

Verdicts: SAFE / UNVERIFIED / SUSPICIOUS / SCAM. Model outputs are bounded signals, never
guaranteed real-world fraud probabilities.
"""
from __future__ import annotations
from typing import Any

from config.logging_config import get_logger
from database.repository import Repository, ThreatIndex
from detection import DetectionResult, RiskResult, Signal
from detection.message_detector import MessageDetector
from detection.url_detector import URLDetector, analyse_upi_uri

log = get_logger("detection.risk_engine")

SAFE_MAX = 29.9
SCAM_MIN = 70.0

ACTIONS = {
    "UNVERIFIED": "No evidence either way. Do not enter credentials or OTP. Verify through the service's official app or contact number.",
    "SAFE": "No scam indicators found. Continue normal caution: never share an OTP, PIN or password, and open banking links only from the official app.",
    "SUSPICIOUS": "Do not click, pay, install anything or share codes. Verify through the official app/website or the number on your card. If in doubt, call 1930 or visit cybercrime.gov.in.",
    "SCAM": "Do not respond, transfer money, scan the code or share any code. Block the sender and report to the 1930 helpline / cybercrime.gov.in. If money was sent, contact your bank immediately.",
}


class RiskEngine:
    def __init__(self, index: ThreatIndex | None = None, *, log_predictions: bool = True):
        self.index = index or ThreatIndex.load()
        self.url_detector = URLDetector(self.index)
        self.message_detector = MessageDetector(url_detector=self.url_detector)
        self.log_predictions = log_predictions

    # ------------------------------------------------------------ aggregation
    @staticmethod
    def _sum(signals: list[Signal], groups: set[str]) -> float:
        return sum(s.weight for s in signals if s.group in groups)

    def _dimensions(self, res: DetectionResult) -> dict[str, float]:
        s = res.signals
        d = res.details
        verified = max([x.weight for x in s if x.group == "verified_threat_intelligence"] or [0.0])
        unverified = self._sum(s, {"threat_intelligence_unverified"})
        verified = max(verified, min(unverified, 45.0) * 0.7)

        domain = self._sum(s, {"domain_reputation", "brand_impersonation", "embedded_url", "url_ml",
                               "url_structure"})
        domain = max(0.0, min(100.0, domain))

        message = self._sum(s, {"message_behaviour", "ml"})   # message-only evidence
        ml = d.get("ml_score") if res.input_type == "message" else None
        if ml is not None:
            # ML is bounded and can never alone cross the SCAM threshold.
            message += min(float(ml) * 35.0, 35.0)
        # The guard signal already carries a bounded -15 credit; do not apply it twice.
        message = max(0.0, min(100.0, message))
        return {
            "message_content_risk": round(message, 2),
            "domain_reputation_risk": round(domain, 2),
            "sender_authenticity_risk": 0.0,       # deliberately separate
            "verified_threat_intelligence": round(verified, 2),
        }

    def _combine(self, res: DetectionResult) -> RiskResult:
        if any(signal.id == "ERROR_HANDLED" for signal in res.signals):
            return self._error_result(res.input_type, res.value, RuntimeError("analysis error handled"))
        dims = self._dimensions(res)
        m, dom, ver = (dims["message_content_risk"], dims["domain_reputation_risk"],
                       dims["verified_threat_intelligence"])
        active = [v for v in (m, dom) if v > 0]
        if len(active) == 2:
            score = 0.55 * dom + 0.45 * m
        elif active:
            score = 0.90 * active[0]
        else:
            score = 0.0
        score = max(score, ver)

        # Strong, corroborated behavioural evidence can reach SCAM without a feed match.
        critical = [s for s in res.signals if s.group == "message_behaviour"
                    and s.id.startswith("pattern_") and s.confidence >= 0.9]
        groups = set(res.details.get("indicator_groups", []))
        if len(critical) >= 1 and len(groups) >= 3:
            score = max(score, 78.0)
        # Domain indicators can converge even when no pattern/feed entry exists.
        lure_tokens = res.details.get("domain_lure_tokens", [])
        fake_gov = bool(res.details.get("domain_fake_government_domain",
                                        res.details.get("fake_government_domain", False)))
        brand_impersonation = any(s.group == "brand_impersonation" and s.weight > 0
                                  for s in res.signals)
        random_label = any(s.id == "random_mixed_domain_label" for s in res.signals)
        credential_surface = any(s.id in {"credential_token_in_host", "credential_token_in_path"}
                                 for s in res.signals)
        # These are transparent multi-signal floors, not a claim of calibrated
        # probability: fake-government impersonation is a strong rule; otherwise
        # require combinations (lures, brand + lure, or random label + credential).
        if fake_gov:
            score = max(score, 80.0)
        elif (len(lure_tokens) >= 2 or (brand_impersonation and lure_tokens)
              or (random_label and credential_surface)):
            score = max(score, 35.0)

        score = round(max(0.0, min(100.0, score)), 2)
        verdict = "SCAM" if score >= SCAM_MIN else "SUSPICIOUS" if score > SAFE_MAX else "SAFE"
        positive_allowlist = bool(res.details.get("positive_allowlist")
                                  or res.details.get("domain_positive_allowlist")
                                  or any(s.id in {"brand_official_domain", "verified_domain"}
                                         for s in res.signals))
        if (res.input_type in {"url", "domain"} and not positive_allowlist
                and verdict == "SAFE"):
            verdict = "UNVERIFIED"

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
        if verdict == "SAFE":
            conf = min(conf, 0.6)
        conf = round(min(0.95, max(0.2, conf)), 2)

        matched = [x.as_dict() for x in signals if x.weight != 0]
        sources = sorted({x.source for x in signals})
        expl = self._explain(verdict, signals, res, dims)
        out = RiskResult(risk_score=score, verdict=verdict, matched_indicators=matched,
                         explanation=expl, evidence_sources=sources, confidence=conf,
                         recommended_action=ACTIONS[verdict],
                         dimensions=dims,
                         sender_authenticity=res.details.get("sender_authenticity", "not_applicable"),
                         input_type=res.input_type,
                         model_version=(self.message_detector.model_version if res.input_type == "message"
                                        else self.url_detector.model_version))
        if self.log_predictions:
            try:
                Repository().log_prediction(res.input_type, verdict, score, conf,
                                            matched[:20], out.model_version)
            except Exception as exc:                              # noqa: BLE001
                log.debug("prediction log skipped: %s", exc)
        return out

    @staticmethod
    def _explain(verdict: str, signals: list[Signal], res: DetectionResult,
                 dims: dict[str, float]) -> str:
        positives = [s for s in signals if s.weight > 0]
        if not positives:
            return ("No scam indicators were found. This is not a certificate of safety: "
                    "an unknown link or sender has simply not matched any verified threat, "
                    "impersonation or behavioural pattern. A model score is only a signal, "
                    "not proof of fraud.")
        parts = [f"Verdict: {verdict}."]
        by_group: dict[str, list[Signal]] = {}
        for s in positives:
            by_group.setdefault(s.group, []).append(s)
        label = {"verified_threat_intelligence": "Verified threat intelligence",
                 "threat_intelligence_unverified": "Unverified feed",
                 "brand_impersonation": "Brand impersonation",
                 "domain_reputation": "Domain reputation",
                 "url_structure": "Link structure",
                 "url_ml": "Offline URL model",
                 "message_behaviour": "Message behaviour",
                 "ml": "Offline model",
                 "embedded_url": "Link inside the message",
                 "payment_intent": "Payment request"}
        for g, items in by_group.items():
            parts.append(f"{label.get(g, g)}: {items[0].description}")
        guards = res.details.get("legitimate_context_guards", [])
        if guards:
            parts.append("Genuine-service wording was also detected and reduced the score.")
        parts.append("A model score is only a signal, not proof of fraud. Verify through official channels.")
        return " ".join(parts)

    # ------------------------------------------------------------ public API
    @staticmethod
    def _error_result(input_type: str, value: Any, exc: Exception) -> RiskResult:
        """Fail closed at the public boundary without leaking exception details.

        A parser/model/runtime error is not evidence of fraud or safety. The
        caller receives an explicit ERROR_HANDLED item and must treat the input
        as unverified rather than trusting a partial analysis.
        """
        raw = value if isinstance(value, str) else ""
        return RiskResult(
            risk_score=0.0,
            verdict="UNVERIFIED",
            matched_indicators=[{
                "id": "ERROR_HANDLED",
                "group": "input_error",
                "severity": "info",
                "description": (f"Analysis could not complete ({type(exc).__name__}). "
                                "No safety conclusion is available."),
                "source": "Public API exception boundary",
                "confidence": 0.0,
                "weight": 0.0,
            }],
            explanation="Analysis failed safely. No evidence either way; do not enter credentials or OTP.",
            evidence_sources=["Public API exception boundary"],
            confidence=0.2,
            recommended_action=("Do not enter credentials or OTP. Retry offline analysis or verify "
                                "through the service's official app or contact number."),
            dimensions={"message_content_risk": 0.0, "domain_reputation_risk": 0.0,
                        "sender_authenticity_risk": 0.0, "verified_threat_intelligence": 0.0},
            sender_authenticity="not_assessed",
            input_type=input_type,
            model_version="none",
        )

    def scan_url(self, url: str) -> RiskResult:
        try:
            return self._combine(self.url_detector.analyse(url))
        except Exception as exc:  # noqa: BLE001 - public API must never leak parser errors
            log.warning("URL analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("url", url, exc)

    def scan_message(self, text: str, sender: str | None = None) -> RiskResult:
        try:
            return self._combine(self.message_detector.analyse(text, sender=sender))
        except Exception as exc:  # noqa: BLE001 - public API must never leak parser errors
            log.warning("Message analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("message", text, exc)

    def scan_domain(self, domain: str) -> RiskResult:
        try:
            from detection.domain_detector import DomainDetector
            return self._combine(DomainDetector(self.index).analyse(domain))
        except Exception as exc:  # noqa: BLE001 - public API must never leak parser errors
            log.warning("Domain analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("domain", domain, exc)

    def scan_qr_payload(self, payload: str) -> RiskResult:
        """QR payload may be a URL, a UPI deep link, or plain text."""
        try:
            p = (payload or "").strip()
            if p.lower().startswith("upi://"):
                return self._combine(analyse_upi_uri(p))
            if p.startswith(("http://", "https://", "www.")):
                return self.scan_url(p)
            # Plain-text QR content: treat as a message so behavioural rules apply.
            return self.scan_message(p)
        except Exception as exc:  # noqa: BLE001 - public API must never leak parser errors
            log.warning("QR payload analysis failed safely (%s)", type(exc).__name__)
            return self._error_result("qr", payload, exc)

    def scan(self, value: str, input_type: str = "auto", sender: str | None = None) -> RiskResult:
        try:
            v = (value or "").strip()
            if input_type == "url":
                return self.scan_url(v)
            if input_type == "message":
                return self.scan_message(v, sender)
            if input_type == "qr":
                return self.scan_qr_payload(v)
            if v.lower().startswith(("http://", "https://", "upi://", "www.")):
                return self.scan_qr_payload(v) if v.lower().startswith("upi://") else self.scan_url(v)
            return self.scan_message(v, sender)
        except Exception as exc:  # noqa: BLE001 - public API must never leak parser errors
            log.warning("Scan dispatch failed safely (%s)", type(exc).__name__)
            inferred_type = input_type if input_type in {"url", "message", "qr"} else "unknown"
            return self._error_result(inferred_type, value, exc)
