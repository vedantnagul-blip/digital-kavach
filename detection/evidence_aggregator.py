"""Evidence aggregation for the four-model Digital Kavach architecture.

Classifier scores are not calibrated fraud probabilities. This component
preserves evidence and uncertainty and owns the final verdict mapping.
"""
from __future__ import annotations
from dataclasses import dataclass, asdict
from math import isfinite
from typing import Any, Iterable

SAFE_MAX = 29.9
SCAM_MIN = 70.0


@dataclass(frozen=True)
class AggregationResult:
    risk_score: float
    verdict: str
    evidence_groups: list[str]
    model_outputs: dict[str, Any]
    uncertainty: list[str]
    explanation: str

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


class EvidenceAggregator:
    """Single final-decision boundary; never double-count detector signals."""

    @staticmethod
    def _valid_score(value: Any) -> float | None:
        try:
            score = float(value)
        except (TypeError, ValueError):
            return None
        if not isfinite(score) or score < 0.0 or score > 1.0:
            return None
        return round(score, 6)

    def aggregate(self, *, risk_score: float, input_type: str,
                  signals: Iterable[Any], details: dict[str, Any],
                  positive_allowlist: bool = False) -> AggregationResult:
        score = float(risk_score)
        if not isfinite(score):
            raise ValueError("risk_score must be finite")
        score = round(max(0.0, min(100.0, score)), 2)
        signal_list = list(signals)
        groups = sorted({str(getattr(s, "group", "unknown"))
                         for s in signal_list
                         if float(getattr(s, "weight", 0.0)) > 0})
        model_outputs = {
            "url_model": self._valid_score(details.get("ml_score"))
                if input_type in {"url", "domain"} else None,
            "message_model": self._valid_score(details.get("ml_score"))
                if input_type == "message" else None,
            "brand_model": self._valid_score(details.get("domain_brand_model_score")),
            "category_model": details.get("category_prediction"),
        }
        uncertainty = []
        for name, output in model_outputs.items():
            if output is None:
                uncertainty.append(f"{name}: unavailable or not applicable")
        if model_outputs["category_model"] is not None:
            uncertainty.append(
                "category_model predicts a scam category; category alone is not evidence that the input is fraudulent"
            )
        if not any(getattr(s, "group", "") == "verified_threat_intelligence"
                   and float(getattr(s, "weight", 0.0)) > 0 for s in signal_list):
            uncertainty.append("No exact verified-threat-intelligence match was established")

        verdict = "SCAM" if score >= SCAM_MIN else (
            "SUSPICIOUS" if score > SAFE_MAX else "SAFE"
        )
        if input_type in {"url", "domain"} and not positive_allowlist and verdict == "SAFE":
            verdict = "UNVERIFIED"
        explanation = (
            f"Final verdict {verdict} from bounded risk score {score:.2f}/100. "
            "The score is an evidence-ranking aid, not a calibrated probability of fraud. "
            "Specialist model outputs are retained separately to prevent double-counting."
        )
        return AggregationResult(score, verdict, groups, model_outputs,
                                 uncertainty, explanation)
