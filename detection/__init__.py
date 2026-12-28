"""Shared detection result types."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from datasets.downloaders import utcnow


@dataclass
class Signal:
    id: str
    group: str
    severity: str  # verified | strong | moderate | weak | info
    description: str
    source: str
    confidence: float = 0.5
    weight: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


SEVERITY_POINTS = {"verified": 100.0, "strong": 25.0, "moderate": 12.0, "weak": 5.0, "info": 0.0}


@dataclass
class DetectionResult:
    input_type: str
    value: str
    signals: list[Signal] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "input_type": self.input_type,
            "value": self.value,
            "signals": [s.as_dict() for s in self.signals],
            "details": self.details,
        }


@dataclass
class RiskResult:
    risk_score: float
    verdict: str  # SAFE | SUSPICIOUS | SCAM
    matched_indicators: list[dict[str, Any]]
    explanation: str
    evidence_sources: list[str]
    confidence: float
    recommended_action: str
    dimensions: dict[str, float]
    sender_authenticity: str
    input_type: str
    model_version: str = "none"
    timestamp: str = field(default_factory=utcnow)
    model_outputs: dict[str, Any] = field(default_factory=dict)
    evidence_aggregation: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
