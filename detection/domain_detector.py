"""Domain reputation detector (Phase 6).

Popularity is a weak bounded signal. An unknown domain is NOT suspicious.
"""

from __future__ import annotations

import re
from typing import Any

from database.repository import ThreatIndex
from datasets.preprocessing import host_of, registered_domain
from detection import DetectionResult, Signal
from detection.brand_impersonation import BrandImpersonationDetector
from features.domain_features import fold_homoglyphs
from features.url_features import extract_url_features
from models.prediction import load_metadata, load_model, predict_proba


class DomainDetector:
    def __init__(
        self, index: ThreatIndex | None = None, brands: BrandImpersonationDetector | None = None
    ):
        self.index = index or ThreatIndex.load()
        self.brands = brands or BrandImpersonationDetector(self.index.official_domains)
        self.brand_model = load_model("brand_model")
        brand_meta = load_metadata("brand_model")
        # Legacy brand artifacts treated unreviewed candidate domains as
        # legitimate negatives; disable them until the corrected retraining.
        if (
            self.brand_model is not None
            and brand_meta.get("training_policy_version") != "curated-official-domain-negatives-v1"
        ):
            self.brand_model = None
            brand_meta = {}
        self.brand_model_version = brand_meta.get("version", "none") if self.brand_model else "none"

    def analyse(self, url_or_domain: str) -> DetectionResult:
        """Analyse a hostname without letting malformed input escape."""
        try:
            return self._analyse(url_or_domain)
        except Exception as exc:  # noqa: BLE001 - domain input is untrusted
            return DetectionResult(
                "domain",
                url_or_domain if isinstance(url_or_domain, str) else "",
                [
                    Signal(
                        "ERROR_HANDLED",
                        "input_error",
                        "info",
                        f"Domain analysis could not complete ({type(exc).__name__}).",
                        "Domain analysis exception boundary",
                        0.0,
                        0.0,
                    )
                ],
                {"valid": False, "error_type": type(exc).__name__},
            )

    def _analyse(self, url_or_domain: str) -> DetectionResult:
        host = (
            host_of(url_or_domain)
            if "://" in url_or_domain
            else (url_or_domain or "").lower().split("/")[0]
        )
        reg = registered_domain(host)
        signals: list[Signal] = []
        details: dict[str, Any] = {"host": host, "registered_domain": reg}
        if not host or "." not in host:
            signals.append(
                Signal(
                    "malformed_host",
                    "domain_reputation",
                    "weak",
                    "No valid hostname could be parsed.",
                    "URL parser",
                    0.5,
                    5,
                )
            )
            return DetectionResult("domain", url_or_domain, signals, details)

        rank = self.index.tranco_ranks.get(reg) or self.index.tranco_ranks.get(host)
        details["tranco_rank"] = rank
        if rank:
            if rank <= 10_000:
                signals.append(
                    Signal(
                        "high_popularity_domain",
                        "domain_reputation",
                        "info",
                        f"Domain is in Tranco top 10k (rank {rank}); weak reputation signal only.",
                        "Tranco top-1M",
                        0.3,
                        -10,
                    )
                )
            elif rank <= 100_000:
                signals.append(
                    Signal(
                        "popular_domain",
                        "domain_reputation",
                        "info",
                        f"Domain is in Tranco top 100k (rank {rank}).",
                        "Tranco top-1M",
                        0.3,
                        -5,
                    )
                )
        if reg in self.index.verified_domains:
            signals.append(
                Signal(
                    "verified_domain",
                    "domain_reputation",
                    "info",
                    f"'{reg}' is in the curated official-domain register.",
                    "Curated official-domain register",
                    0.8,
                    -20,
                )
            )

        brand_signals, matches = self.brands.analyse(host)
        signals.extend(brand_signals)
        details["brand_matches"] = [m.as_dict() for m in matches]
        # Auxiliary synthetic-trained model: weak corroboration only, and never
        # overrides an exact official-domain match.
        folded_host = fold_homoglyphs(host)
        tokens = {
            d["domain"].split(".")[0]
            for d in self.brands.official_domains
            if len(d["domain"].split(".")[0]) >= 4
        }
        plausible = any(t in folded_host for t in tokens)
        if (
            self.brand_model is not None
            and plausible
            and not any(m.kind == "official" for m in matches)
        ):
            p = predict_proba(self.brand_model, [reg])[0]
            details["brand_model_score"] = round(float(p), 4)
            details["brand_model_note"] = (
                "Trained on synthetic .example lookalikes; weak signal only."
            )
            if p >= 0.85 and not any(
                m.kind in ("homoglyph", "typosquat", "deceptive_subdomain") for m in matches
            ):
                signals.append(
                    Signal(
                        "brand_model_lookalike",
                        "brand_impersonation",
                        "weak",
                        "Auxiliary synthetic-trained model sees lookalike-like character patterns.",
                        f"Synthetic brand model {self.brand_model_version}",
                        0.4,
                        5,
                    )
                )

        f = extract_url_features("http://" + host + "/")
        if f["has_ip_host"]:
            signals.append(
                Signal(
                    "ip_literal_host",
                    "domain_reputation",
                    "moderate",
                    "The hostname is a raw IP address, uncommon for genuine banking/login pages.",
                    "URL structure",
                    0.6,
                    15,
                )
            )
        if f["has_punycode"] or f["non_ascii_host"]:
            signals.append(
                Signal(
                    "punycode_host",
                    "domain_reputation",
                    "moderate",
                    "Internationalised/punycode hostname; used in homoglyph lookalikes.",
                    "URL structure",
                    0.6,
                    8,
                )
            )

        # Domain reputation vocabulary must be derived from the hostname only.
        # Generic URL paths such as /login or /verify are common on legitimate
        # services and are assessed separately by URL-structure/message evidence.
        labels = [part for part in re.split(r"[.\-_]", host.lower()) if part]
        all_tokens = labels
        fake_gov_tokens = {
            "gov",
            "govt",
            "parivahan",
            "echallan",
            "uidai",
            "incometax",
            "epfo",
            "digilocker",
            "gst",
        }
        trusted_gov_suffix = host.endswith((".gov.in", ".nic.in"))
        fake_gov = bool(fake_gov_tokens.intersection(labels)) and not trusted_gov_suffix
        details["fake_government_domain"] = fake_gov
        details["positive_allowlist"] = bool(
            reg in self.index.verified_domains
            or any(m.kind == "official" for m in matches)
            or trusted_gov_suffix
        )
        if fake_gov:
            signals.append(
                Signal(
                    "fake_government_domain",
                    "domain_reputation",
                    "strong",
                    "Government-service wording appears in a hostname that does not end in .gov.in or .nic.in.",
                    "Offline government-domain suffix rule",
                    0.9,
                    80,
                )
            )

        lure_words = {
            "free",
            "gift",
            "claim",
            "prize",
            "reward",
            "bonus",
            "offer",
            "offers",
            "kyc",
            "verify",
            "update",
            "refund",
            "challan",
            "echallan",
            "otp",
            "login",
            "secure",
            "support",
            "lottery",
            "billing",
            "cashback",
            "win",
            "winner",
            "urgent",
            "inaam",
            "inaami",
            "muft",
            "uphaar",
            "puraskar",
            "bakshis",
            "paritoshik",
            "lavkar",
            "tatkal",
            "inaamjinka",
        }
        lures = sorted(set(all_tokens).intersection(lure_words))
        details["lure_tokens"] = lures
        if lures:
            signals.append(
                Signal(
                    "domain_lure_vocabulary",
                    "domain_reputation",
                    "weak",
                    "Lure/credential wording appears in the hostname or path: "
                    + ", ".join(lures[:5])
                    + ".",
                    "Offline multilingual lure lexicon",
                    0.65,
                    14,
                )
            )
        if len(lures) >= 2:
            signals.append(
                Signal(
                    "multiple_domain_lures",
                    "domain_reputation",
                    "moderate",
                    "Multiple independent lure tokens appear together in the hostname/path.",
                    "Offline multilingual lure lexicon",
                    0.7,
                    18,
                )
            )

        random_labels = [
            label
            for label in labels
            if len(label) >= 6 and re.search(r"[a-z]", label) and re.search(r"[0-9]", label)
        ]
        if random_labels:
            signals.append(
                Signal(
                    "random_mixed_domain_label",
                    "domain_reputation",
                    "weak",
                    "Hostname contains a mixed letter/digit label consistent with generated domains.",
                    "Offline hostname structure",
                    0.55,
                    12,
                )
            )
        return DetectionResult("domain", url_or_domain, signals, details)
