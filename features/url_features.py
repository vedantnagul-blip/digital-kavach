"""URL-string features only.

No DNS, WHOIS, redirects, page content or network access. Every feature here is
computable offline at scan time, which avoids training/serving skew.

LEAKAGE NOTE: PhiUSIIL was collected with https:// and www. on 100% of its
legitimate rows. We therefore EXCLUDE `is_https` and `has_www` from the ML
feature vector (see ML_FEATURES) and never use them to declare a URL safe.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urlsplit

from config.settings import KB
from datasets.preprocessing import domain_parts, is_ip_host

SUSPICIOUS_EXT = (".exe", ".apk", ".zip", ".rar", ".scr", ".js", ".vbs", ".bat", ".msi", ".dmg")
CREDENTIAL_TOKENS = (
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "signin",
    "banking",
    "kyc",
    "wallet",
)


@lru_cache(maxsize=1)
def _knowledge_base_domains() -> tuple[frozenset[str], frozenset[str], frozenset[str]]:
    """Load only reviewed official-domain references for deterministic URL features."""
    brand_domains: set[str] = set()
    brand_tokens: set[str] = set()
    verified_domains: set[str] = set()
    try:
        payload = json.loads((KB / "brand_domains.json").read_text(encoding="utf-8"))
        for record in payload.get("records", []):
            if record.get("verification_status") not in {
                "curated_official_reference",
                "reviewed_official",
            }:
                continue
            domain = str(record.get("domain", "")).strip().lower()
            if domain:
                brand_domains.add(domain)
                token = domain.split(".")[0]
                if len(token) >= 3:
                    brand_tokens.add(token)
    except (OSError, ValueError, TypeError):
        pass
    try:
        payload = json.loads((KB / "verified_domains.json").read_text(encoding="utf-8"))
        for record in payload.get("records", []):
            if record.get("verification_status") not in {
                "curated_official_reference",
                "reviewed_official",
            }:
                continue
            domain = str(record.get("domain", "")).strip().lower()
            if domain:
                verified_domains.add(domain)
    except (OSError, ValueError, TypeError):
        pass
    return frozenset(brand_domains), frozenset(brand_tokens), frozenset(verified_domains)


def _matches_domain(host: str, domains: frozenset[str]) -> bool:
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def extract_url_features(url: str) -> dict[str, float]:
    s = (url or "").strip()
    out = {k: 0.0 for k in ALL_FEATURES}
    if not s:
        return out
    try:
        if "://" not in s:
            s = "http://" + s
        p = urlsplit(s)
        host = (p.hostname or "").lower()
        path = p.path or ""
        query = p.query or ""
        reg, sub, suffix, _ = domain_parts(s)
        labels = [x for x in host.split(".") if x]
        tokens = re.split(r"[^\w]+", host)
        longest = max((len(t) for t in tokens), default=0)
        out.update(
            {
                "url_length": float(len(s)),
                "host_length": float(len(host)),
                "path_length": float(len(path)),
                "query_length": float(len(query)),
                "num_dots": float(s.count(".")),
                "num_hyphens": float(host.count("-")),
                "num_digits": float(sum(c.isdigit() for c in s)),
                "digit_ratio": float(sum(c.isdigit() for c in s) / max(len(s), 1)),
                "num_special_chars": float(sum(not c.isalnum() for c in s)),
                "num_subdomains": float(len(labels[:-2]) if len(labels) > 2 else 0),
                "has_ip_host": float(is_ip_host(s)),
                "is_https": float(p.scheme.lower() == "https"),
                "has_www": float(host.startswith("www.")),
                "has_punycode": float("xn--" in host),
                "non_ascii_host": float(any(ord(c) > 127 for c in host)),
                "has_at_symbol": float("@" in s),
                "has_explicit_port": float(bool(p.port)),
                "num_slashes": float(path.count("/")),
                "tld_length": float(len(suffix)),
                "suspicious_extension": float(path.lower().endswith(SUSPICIOUS_EXT)),
                "host_entropy": round(_entropy(host), 4),
                "url_entropy": round(_entropy(s), 4),
                "longest_host_token": float(longest),
                "num_query_params": float(query.count("&") + 1 if query else 0),
                "percent_encoded": float(s.count("%")),
                "double_slash_in_path": float("//" in path),
                "credential_token_in_path": float(
                    any(t in path.lower() for t in CREDENTIAL_TOKENS)
                ),
                "credential_token_in_host": float(any(t in host for t in CREDENTIAL_TOKENS)),
                "domain_length": float(len(reg)),
                "hyphen_in_domain": float("-" in reg),
                "digit_in_domain": float(any(c.isdigit() for c in reg)),
                "path_has_brand_token": float(
                    any(
                        t in path.lower()
                        for t in (
                            "sbi",
                            "hdfc",
                            "icici",
                            "axis",
                            "paytm",
                            "phonepe",
                            "paypal",
                            "amazon",
                            "flipkart",
                        )
                    )
                ),
                "has_fragment": float("#" in s),
                # 0.0 is a numeric default for the feature, not a credential (B105 false positive).
                "kb_brand_domain_match": 0.0,  # nosec B105
                "kb_verified_domain_match": 0.0,
                "kb_brand_token_in_host": 0.0,
                "kb_brand_lure_combination": 0.0,
            }
        )
        brand_domains, brand_tokens, trusted_domains = _knowledge_base_domains()
        out["kb_brand_domain_match"] = float(_matches_domain(host, brand_domains))
        out["kb_verified_domain_match"] = float(_matches_domain(host, trusted_domains))
        host_labels = set(re.split(r"[^a-z0-9]+", host.lower()))
        brand_hit = any(token in host_labels for token in brand_tokens)
        lure_hit = any(
            token in host.lower()
            for token in (
                "verify",
                "secure",
                "login",
                "update",
                "support",
                "kyc",
                "refund",
                "reward",
            )
        )
        out["kb_brand_token_in_host"] = float(brand_hit)
        out["kb_brand_lure_combination"] = float(brand_hit and lure_hit)
    except (ValueError, AttributeError):
        out["url_length"] = float(len(s))
    return out


ALL_FEATURES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "num_dots",
    "num_hyphens",
    "num_digits",
    "digit_ratio",
    "num_special_chars",
    "num_subdomains",
    "has_ip_host",
    "is_https",
    "has_www",
    "has_punycode",
    "non_ascii_host",
    "has_at_symbol",
    "has_explicit_port",
    "num_slashes",
    "tld_length",
    "suspicious_extension",
    "host_entropy",
    "url_entropy",
    "longest_host_token",
    "num_query_params",
    "percent_encoded",
    "double_slash_in_path",
    "credential_token_in_path",
    "credential_token_in_host",
    "domain_length",
    "hyphen_in_domain",
    "digit_in_domain",
    "path_has_brand_token",
    "has_fragment",
    "kb_brand_domain_match",
    "kb_verified_domain_match",
    "kb_brand_token_in_host",
    "kb_brand_lure_combination",
]

# Excluded from ML: dataset-collection artifacts, not real-world evidence.
ML_EXCLUDED = {"is_https", "has_www", "has_fragment"}
ML_FEATURES = [f for f in ALL_FEATURES if f not in ML_EXCLUDED]


def feature_vector(url: str) -> list[float]:
    d = extract_url_features(url)
    return [d[k] for k in ML_FEATURES]
