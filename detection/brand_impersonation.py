"""Brand-impersonation detector (Phase 6)."""

from __future__ import annotations

import json
import re
from typing import Any

from config.settings import KB
from detection import DetectionResult, Signal
from features.domain_features import BrandMatch, analyse_brand


class BrandImpersonationDetector:
    def __init__(self, official_domains: list[dict[str, Any]] | None = None):
        if official_domains is None:
            p = KB / "brand_domains.json"
            official_domains = (
                json.loads(p.read_text(encoding="utf-8"))["records"] if p.exists() else []
            )
        self.official_domains = official_domains

    def analyse(self, url: str) -> tuple[list[Signal], list[BrandMatch]]:
        matches = analyse_brand(url, self.official_domains)
        signals: list[Signal] = []
        host = (url or "").lower().strip()
        if "://" in host:
            from urllib.parse import urlsplit

            host = (urlsplit(host).hostname or "").lower()
        host = host.split("/")[0].split(":")[0]
        labels = [part for part in re.split(r"[.\-_]", host) if part]
        for record in self.official_domains:
            if (
                not isinstance(record, dict)
                or record.get("verification_status") != "curated_official_reference"
            ):
                continue
            official = str(record.get("domain", "")).lower()
            if not official or host == official or host.endswith("." + official):
                continue
            for alias in record.get("aliases", []):
                token = re.sub(r"[^a-z0-9]", "", str(alias).lower())
                if len(token) >= 3 and token in labels:
                    signals.append(
                        Signal(
                            "brand_alias_lookalike",
                            "brand_impersonation",
                            "strong",
                            f"Hostname contains the {record.get('brand', token)} brand alias '{token}' but is not on its curated domain ({official}).",
                            str(record.get("source", "Curated brand-domain reference")),
                            0.85,
                            35,
                        )
                    )
                    break
        for m in matches:
            if m.kind == "official":
                signals.append(
                    Signal(
                        "brand_official_domain",
                        "domain_reputation",
                        "info",
                        m.evidence,
                        "Curated official-domain register",
                        m.confidence,
                        -20,
                    )
                )
            elif m.kind in ("homoglyph", "typosquat", "deceptive_subdomain"):
                signals.append(
                    Signal(
                        f"brand_{m.kind}",
                        "brand_impersonation",
                        "strong",
                        m.evidence,
                        "Brand impersonation engine",
                        m.confidence,
                        35,
                    )
                )
            else:
                signals.append(
                    Signal(
                        f"brand_{m.kind}",
                        "brand_impersonation",
                        "moderate",
                        m.evidence,
                        "Brand impersonation engine",
                        m.confidence,
                        18,
                    )
                )
        return signals, matches

    def result(self, url: str) -> DetectionResult:
        signals, matches = self.analyse(url)
        return DetectionResult("url", url, signals, {"matches": [m.as_dict() for m in matches]})
