"""Evidence aggregation for the four-model Digital Kavach architecture.

Classifier scores are not calibrated fraud probabilities. This component
preserves evidence and uncertainty and owns the final verdict mapping.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass
from math import isfinite
from typing import Any

SAFE_MAX = 29.9
SCAM_MIN = 70.0


@dataclass(frozen=True)
class AggregationResult:
    risk_score: float
    verdict: str
    evidence_groups: list[str]
    model_outputs: dict[str, Any]
    calibration_status: dict[str, str]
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

    def aggregate(
        self,
        *,
        risk_score: float,
        input_type: str,
        signals: Iterable[Any],
        details: dict[str, Any],
        positive_allowlist: bool = False,
    ) -> AggregationResult:
        score = float(risk_score)
        if not isfinite(score):
            raise ValueError("risk_score must be finite")
        score = round(max(0.0, min(100.0, score)), 2)
        signal_list = list(signals)
        groups = sorted(
            {
                str(getattr(s, "group", "unknown"))
                for s in signal_list
                if float(getattr(s, "weight", 0.0)) > 0
            }
        )
        embedded = details.get("embedded_specialist_outputs", [])
        embedded_url_scores = [
            score
            for score in (
                self._valid_score(item.get("url_model_score"))
                for item in embedded
                if isinstance(item, dict)
            )
            if score is not None
        ]
        embedded_brand_scores = [
            score
            for score in (
                self._valid_score(item.get("brand_model_score"))
                for item in embedded
                if isinstance(item, dict)
            )
            if score is not None
        ]
        direct_url_score = (
            self._valid_score(details.get("ml_score")) if input_type in {"url", "domain"} else None
        )
        direct_brand_score = self._valid_score(
            details.get("domain_brand_model_score", details.get("brand_model_score"))
        )
        model_outputs = {
            "url_model": direct_url_score
            if direct_url_score is not None
            else (max(embedded_url_scores) if embedded_url_scores else None),
            "message_model": self._valid_score(details.get("ml_score"))
            if input_type == "message"
            else None,
            "brand_model": direct_brand_score
            if direct_brand_score is not None
            else (max(embedded_brand_scores) if embedded_brand_scores else None),
            "category_model": details.get("category_prediction"),
        }
        calibration_status = {
            name: ("unavailable_or_not_applicable" if output is None else "uncalibrated_signal")
            for name, output in model_outputs.items()
        }
        uncertainty = [
            "Model scores are specialist signals, not calibrated real-world fraud probabilities"
        ]
        for name, output in model_outputs.items():
            if output is None:
                uncertainty.append(f"{name}: unavailable or not applicable")
        if model_outputs["category_model"] is not None:
            uncertainty.append(
                "category_model predicts a scam category; category alone is not evidence that the input is fraudulent"
            )
        if not any(
            getattr(s, "group", "") == "verified_threat_intelligence"
            and float(getattr(s, "weight", 0.0)) > 0
            for s in signal_list
        ):
            uncertainty.append("No exact verified-threat-intelligence match was established")

        verdict = "SCAM" if score >= SCAM_MIN else ("SUSPICIOUS" if score > SAFE_MAX else "SAFE")
        if input_type in {"url", "domain"} and not positive_allowlist and verdict == "SAFE":
            verdict = "UNVERIFIED"
        explanation = (
            f"Final verdict {verdict} from bounded risk score {score:.2f}/100. "
            "The score is an evidence-ranking aid, not a calibrated probability of fraud. "
            "Specialist model outputs are retained separately to prevent double-counting."
        )
        return AggregationResult(
            score, verdict, groups, model_outputs, calibration_status, uncertainty, explanation
        )
