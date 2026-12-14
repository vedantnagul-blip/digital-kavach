"""Brand-impersonation detector (Phase 6)."""
from __future__ import annotations
import json
from dataclasses import dataclass
from typing import Any

from config.settings import KB
from features.domain_features import BrandMatch, analyse_brand
from detection import Signal, DetectionResult


class BrandImpersonationDetector:
    def __init__(self, official_domains: list[dict[str, Any]] | None = None):
        if official_domains is None:
            p = KB / "brand_domains.json"
            official_domains = json.loads(p.read_text(encoding="utf-8"))["records"] if p.exists() else []
        self.official_domains = official_domains

    def analyse(self, url: str) -> tuple[list[Signal], list[BrandMatch]]:
        matches = analyse_brand(url, self.official_domains)
        signals: list[Signal] = []
        for m in matches:
            if m.kind == "official":
                signals.append(Signal("brand_official_domain", "domain_reputation", "info",
                                     m.evidence, "Curated official-domain register", m.confidence, -20))
            elif m.kind in ("homoglyph", "typosquat", "deceptive_subdomain"):
                signals.append(Signal(f"brand_{m.kind}", "brand_impersonation", "strong",
                                     m.evidence, "Brand impersonation engine", m.confidence, 35))
            else:
                signals.append(Signal(f"brand_{m.kind}", "brand_impersonation", "moderate",
                                     m.evidence, "Brand impersonation engine", m.confidence, 18))
        return signals, matches

    def result(self, url: str) -> DetectionResult:
        signals, matches = self.analyse(url)
        return DetectionResult("url", url, signals,
                               {"matches": [m.as_dict() for m in matches]})
