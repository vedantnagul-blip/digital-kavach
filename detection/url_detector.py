"""URL analysis engine (Phase 6).

Combines: verified threat-feed matches, domain reputation, brand impersonation,
URL structure, and an OPTIONAL offline ML score. No network access, no page
fetch, no redirect following, no DNS lookups.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qs, urlsplit

from database.repository import ThreatIndex
from datasets.preprocessing import host_of, normalize_url, registered_domain
from detection import DetectionResult, Signal
from detection.domain_detector import DomainDetector
from features.url_features import extract_url_features
from models.prediction import load_metadata, load_model, predict_proba_features

_UPI = re.compile(r"^upi://", re.I)


def _structural_signals(f: dict[str, float]) -> list[Signal]:
    s: list[Signal] = []
    if f["has_at_symbol"]:
        s.append(
            Signal(
                "at_symbol_in_url",
                "url_structure",
                "strong",
                "The URL contains '@', which can make text before it look like the destination while the actual host is after it.",
                "URL structure",
                0.9,
                40,
            )
        )
    if f["suspicious_extension"]:
        s.append(
            Signal(
                "downloadable_file_in_path",
                "url_structure",
                "moderate",
                "The link points to an executable/archive-style file.",
                "URL structure",
                0.6,
                8,
            )
        )
    if f["num_subdomains"] >= 4:
        s.append(
            Signal(
                "deep_subdomain_chain",
                "url_structure",
                "weak",
                "Unusually deep subdomain chain.",
                "URL structure",
                0.5,
                5,
            )
        )
    if f["credential_token_in_host"]:
        s.append(
            Signal(
                "credential_token_in_host",
                "url_structure",
                "weak",
                "Login/verify-style token inside the hostname.",
                "URL structure",
                0.5,
                5,
            )
        )
    if f["credential_token_in_path"]:
        s.append(
            Signal(
                "credential_token_in_path",
                "url_structure",
                "weak",
                "Login/verify-style token in the link path (weak on its own).",
                "URL structure",
                0.4,
                5,
            )
        )
    if f["url_length"] > 150:
        s.append(
            Signal(
                "very_long_url",
                "url_structure",
                "weak",
                "Unusually long URL.",
                "URL structure",
                0.4,
                3,
            )
        )
    if f["percent_encoded"] > 5:
        s.append(
            Signal(
                "heavy_percent_encoding",
                "url_structure",
                "weak",
                "Heavy percent-encoding can obscure the destination.",
                "URL structure",
                0.5,
                5,
            )
        )
    return s


def analyse_upi_uri(uri: str) -> DetectionResult:
    """UPI deep links are payment *intents*, not URLs. Analyse without visiting."""
    signals: list[Signal] = []
    details: dict[str, Any] = {"kind": "upi_intent"}
    try:
        p = urlsplit(uri)
        q = parse_qs(p.query)
        details["params"] = {k: v[0][:80] for k, v in q.items()}
        if q.get("pa"):
            signals.append(
                Signal(
                    "upi_payment_intent",
                    "payment_intent",
                    "weak",
                    "This QR code opens a UPI payment/authorisation request, not a webpage.",
                    "UPI URI parser",
                    0.8,
                    5,
                )
            )
        if q.get("am"):
            signals.append(
                Signal(
                    "upi_amount_present",
                    "payment_intent",
                    "weak",
                    f"A fixed amount ({q['am'][0]}) is embedded in the request.",
                    "UPI URI parser",
                    0.7,
                    5,
                )
            )
        if any(k in q for k in ("tr", "tn", "mc")):
            details["has_transaction_reference"] = True
    except ValueError as exc:
        signals.append(
            Signal(
                "malformed_upi_uri",
                "payment_intent",
                "weak",
                f"Could not parse UPI URI: {exc}",
                "UPI URI parser",
                0.5,
                5,
            )
        )
    return DetectionResult("qr", uri, signals, details)


class URLDetector:
    def __init__(
        self,
        index: ThreatIndex | None = None,
        domain_detector: DomainDetector | None = None,
        model_name: str = "url_model",
    ):
        self.index = index or ThreatIndex.load()
        self.domains = domain_detector or DomainDetector(self.index)
        self.model = load_model(model_name)
        self.model_meta = load_metadata(model_name)
        # Never feed a new feature vector to an artifact trained with a
        # different schema. Keep rule-based URL analysis available offline.
        if self.model is not None:
            from features.url_features import ML_FEATURES

            if list(self.model_meta.get("feature_set", [])) != list(ML_FEATURES):
                self.model = None
                self.model_meta = {}
        self.model_version = self.model_meta.get("version", "none") if self.model else "none"

    def analyse(self, url: str) -> DetectionResult:
        """Analyse locally; malformed input and parser failures become evidence."""
        try:
            return self._analyse(url)
        except Exception as exc:  # noqa: BLE001 - untrusted URL must never crash analysis
            return DetectionResult(
                "url",
                url if isinstance(url, str) else "",
                [
                    Signal(
                        "ERROR_HANDLED",
                        "input_error",
                        "info",
                        f"URL analysis could not complete ({type(exc).__name__}).",
                        "URL analysis exception boundary",
                        0.0,
                        0.0,
                    )
                ],
                {"valid": False, "error_type": type(exc).__name__},
            )

    def _analyse(self, url: str) -> DetectionResult:
        raw = (url or "").strip()
        if not raw:
            return DetectionResult(
                "url",
                "",
                [
                    Signal(
                        "empty_input",
                        "input",
                        "weak",
                        "Empty input; nothing to analyse.",
                        "Input validator",
                        1.0,
                        0,
                    )
                ],
                {"valid": False},
            )
        if _UPI.match(raw):
            return analyse_upi_uri(raw)
        norm = normalize_url(raw)
        host = host_of(norm)
        signals: list[Signal] = []
        # Inspect the original authority before canonicalisation removes user-info.
        authority_input = raw if "://" in raw else "http://" + raw
        try:
            authority = urlsplit(authority_input).netloc
        except ValueError:
            authority = ""
        if "@" in authority:
            signals.append(
                Signal(
                    "at_symbol_in_url",
                    "url_structure",
                    "strong",
                    "The URL contains user-info before @; the actual destination host is after @.",
                    "URL structure",
                    0.9,
                    40,
                )
            )
        details: dict[str, Any] = {
            "normalized_url": norm,
            "host": host,
            "registered_domain": registered_domain(norm),
            "valid": True,
        }
        if not host or "." not in host or " " in host:
            signals.append(
                Signal(
                    "malformed_url",
                    "input",
                    "weak",
                    "Malformed URL: no usable hostname.",
                    "Input validator",
                    0.9,
                    5,
                )
            )
            return DetectionResult("url", raw, signals, {**details, "valid": False})

        # 1) Verified threat intelligence (separate evidence class).
        hits = self.index.lookup(norm)
        details["threat_matches"] = hits
        for kind, meta in hits.items():
            if kind in ("verified_phishing", "verified_phishing_domain"):
                signals.append(
                    Signal(
                        f"threat_{kind}",
                        "verified_threat_intelligence",
                        "verified",
                        "Exact match against a community-verified active phishing record."
                        if kind == "verified_phishing"
                        else "Domain appears in verified phishing records.",
                        meta.get("source", "PhishTank"),
                        float(meta.get("confidence", 0.9)),
                        100,
                    )
                )
            elif kind in ("malware_urls", "malware_domain"):
                signals.append(
                    Signal(
                        f"threat_{kind}",
                        "verified_threat_intelligence",
                        "verified",
                        "Match against a malware-distribution indicator (NOT a phishing label).",
                        meta.get("source", "URLhaus"),
                        float(meta.get("confidence", 0.9)),
                        95,
                    )
                )
            else:
                signals.append(
                    Signal(
                        f"threat_{kind}",
                        "threat_intelligence_unverified",
                        "moderate",
                        "Match in an automated, unverified phishing feed. Treat as suspicious only.",
                        meta.get("source", "OpenPhish community feed"),
                        0.6,
                        25,
                    )
                )

        # 2) Domain reputation + brand impersonation.
        dom = self.domains.analyse(norm)
        signals.extend(dom.signals)
        details.update({f"domain_{k}": v for k, v in dom.details.items()})

        # 3) URL structure (weak evidence only).
        f = extract_url_features(norm)
        signals.extend(_structural_signals(f))
        if f["has_ip_host"]:
            signals.append(
                Signal(
                    "ip_literal_host",
                    "url_structure",
                    "moderate",
                    "The destination uses a raw IP address instead of a registered hostname; verify it before opening.",
                    "URL structure",
                    0.7,
                    35,
                )
            )
        details["url_features"] = {
            k: f[k]
            for k in (
                "url_length",
                "num_subdomains",
                "has_ip_host",
                "has_punycode",
                "suspicious_extension",
            )
        }

        # 4) Optional offline ML score. Never presented as a fraud probability.
        if self.model is not None:
            import numpy as np

            from features.url_features import ML_FEATURES

            d = extract_url_features(norm)
            vec = np.array([[d[k] for k in ML_FEATURES]], dtype=float)
            score = predict_proba_features(self.model, vec)
            details["ml_score"] = round(float(score[0]), 4)
            details["ml_note"] = (
                "Model output is a risk signal, NOT a calibrated real-world fraud probability."
            )
            # Distribution-shift guard: PhiUSIIL legitimate rows were collected as
            # full www. homepage URLs. Bare https://domain/ links are far outside
            # that distribution (measured 97% false flags on Tranco controls), so
            # the ML signal is suppressed for them rather than trusted.
            reg = details["registered_domain"]
            popular = reg in self.index.tranco_ranks or reg in self.index.verified_domains
            bare = f["path_length"] <= 1 and f["query_length"] == 0 and f["num_dots"] <= 2
            if bare:
                details["ml_applicability"] = "low_bare_homepage"
                details["ml_suppressed_reason"] = (
                    "Bare homepage URL is outside the training distribution; "
                    "ML score recorded but not used as evidence."
                )
            elif popular:
                details["ml_applicability"] = "suppressed_popular_domain"
                details["ml_suppressed_reason"] = (
                    "Popularity/official-domain evidence present; URL ML is "
                    "suppressed because it flags legitimate-looking URLs at a very high rate."
                )
            else:
                details["ml_applicability"] = "in_distribution"
            if details["ml_applicability"] == "in_distribution" and details["ml_score"] >= 0.7:
                signals.append(
                    Signal(
                        "ml_url_high",
                        "url_ml",
                        "moderate",
                        "The offline URL model rates this link as phishing-like.",
                        f"Offline URL model {self.model_version}",
                        0.6,
                        18,
                    )
                )
        else:
            details["ml_score"] = None
        return DetectionResult("url", raw, signals, details)
