"""Domain reputation detector (Phase 6).

Popularity is a weak bounded signal. An unknown domain is NOT suspicious.
"""
from __future__ import annotations
from typing import Any

from database.repository import ThreatIndex
from datasets.preprocessing import domain_parts, registered_domain, host_of
from detection import Signal, DetectionResult
from detection.brand_impersonation import BrandImpersonationDetector
from features.url_features import extract_url_features
from features.domain_features import fold_homoglyphs
from models.prediction import load_model, load_metadata, predict_proba


class DomainDetector:
    def __init__(self, index: ThreatIndex | None = None, brands: BrandImpersonationDetector | None = None):
        self.index = index or ThreatIndex.load()
        self.brands = brands or BrandImpersonationDetector(self.index.official_domains)
        self.brand_model = load_model("brand_model")
        self.brand_model_version = load_metadata("brand_model").get("version", "none") if self.brand_model else "none"

    def analyse(self, url_or_domain: str) -> DetectionResult:
        host = host_of(url_or_domain) if "://" in url_or_domain else (url_or_domain or "").lower().split("/")[0]
        reg = registered_domain(host)
        signals: list[Signal] = []
        details: dict[str, Any] = {"host": host, "registered_domain": reg}
        if not host or "." not in host:
            signals.append(Signal("malformed_host", "domain_reputation", "weak",
                                   "No valid hostname could be parsed.", "URL parser", 0.5, 5))
            return DetectionResult("domain", url_or_domain, signals, details)

        rank = self.index.tranco_ranks.get(reg) or self.index.tranco_ranks.get(host)
        details["tranco_rank"] = rank
        if rank:
            if rank <= 10_000:
                signals.append(Signal("high_popularity_domain", "domain_reputation", "info",
                                      f"Domain is in Tranco top 10k (rank {rank}); weak reputation signal only.",
                                      "Tranco top-1M", 0.3, -10))
            elif rank <= 100_000:
                signals.append(Signal("popular_domain", "domain_reputation", "info",
                                      f"Domain is in Tranco top 100k (rank {rank}).", "Tranco top-1M", 0.3, -5))
        if reg in self.index.verified_domains:
            signals.append(Signal("verified_domain", "domain_reputation", "info",
                                  f"'{reg}' is in the curated official-domain register.",
                                  "Curated official-domain register", 0.8, -20))

        brand_signals, matches = self.brands.analyse(host)
        signals.extend(brand_signals)
        details["brand_matches"] = [m.as_dict() for m in matches]
        # Auxiliary synthetic-trained model: weak corroboration only, and never
        # overrides an exact official-domain match.
        folded_host = fold_homoglyphs(host)
        tokens = {d["domain"].split(".")[0] for d in self.brands.official_domains
                  if len(d["domain"].split(".")[0]) >= 4}
        plausible = any(t in folded_host for t in tokens)
        if (self.brand_model is not None and plausible
                and not any(m.kind == "official" for m in matches)):
            p = predict_proba(self.brand_model, [reg])[0]
            details["brand_model_score"] = round(float(p), 4)
            details["brand_model_note"] = "Trained on synthetic .example lookalikes; weak signal only."
            if p >= 0.85 and not any(m.kind in ("homoglyph", "typosquat", "deceptive_subdomain") for m in matches):
                signals.append(Signal("brand_model_lookalike", "brand_impersonation", "weak",
                                      "Auxiliary synthetic-trained model sees lookalike-like character patterns.",
                                      f"Synthetic brand model {self.brand_model_version}", 0.4, 5))

        f = extract_url_features("http://" + host + "/")
        if f["has_ip_host"]:
            signals.append(Signal("ip_literal_host", "domain_reputation", "moderate",
                                  "The hostname is a raw IP address, uncommon for genuine banking/login pages.",
                                  "URL structure", 0.6, 15))
        if f["has_punycode"] or f["non_ascii_host"]:
            signals.append(Signal("punycode_host", "domain_reputation", "moderate",
                                  "Internationalised/punycode hostname; used in homoglyph lookalikes.",
                                  "URL structure", 0.6, 8))
        return DetectionResult("domain", url_or_domain, signals, details)
