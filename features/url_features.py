"""URL-string features only.

No DNS, WHOIS, redirects, page content or network access. Every feature here is
computable offline at scan time, which avoids training/serving skew.

LEAKAGE NOTE: PhiUSIIL was collected with https:// and www. on 100% of its
legitimate rows. We therefore EXCLUDE `is_https` and `has_www` from the ML
feature vector (see ML_FEATURES) and never use them to declare a URL safe.
"""
from __future__ import annotations
import math
import re
from collections import Counter
from urllib.parse import urlsplit

from datasets.preprocessing import domain_parts, is_ip_host

SUSPICIOUS_EXT = (".exe", ".apk", ".zip", ".rar", ".scr", ".js", ".vbs", ".bat", ".msi", ".dmg")
CREDENTIAL_TOKENS = ("login", "verify", "secure", "account", "update", "signin", "banking", "kyc", "wallet")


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
        out.update({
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
            "credential_token_in_path": float(any(t in path.lower() for t in CREDENTIAL_TOKENS)),
            "credential_token_in_host": float(any(t in host for t in CREDENTIAL_TOKENS)),
            "domain_length": float(len(reg)),
            "hyphen_in_domain": float("-" in reg),
            "digit_in_domain": float(any(c.isdigit() for c in reg)),
            "path_has_brand_token": float(any(t in path.lower() for t in ("sbi", "hdfc", "icici", "axis", "paytm", "phonepe", "paypal", "amazon", "flipkart"))),
            "has_fragment": float("#" in s),
        })
    except (ValueError, AttributeError):
        out["url_length"] = float(len(s))
    return out


ALL_FEATURES = [
    "url_length", "host_length", "path_length", "query_length", "num_dots",
    "num_hyphens", "num_digits", "digit_ratio", "num_special_chars",
    "num_subdomains", "has_ip_host", "is_https", "has_www", "has_punycode",
    "non_ascii_host", "has_at_symbol", "has_explicit_port", "num_slashes",
    "tld_length", "suspicious_extension", "host_entropy", "url_entropy",
    "longest_host_token", "num_query_params", "percent_encoded",
    "double_slash_in_path", "credential_token_in_path", "credential_token_in_host",
    "domain_length", "hyphen_in_domain", "digit_in_domain",
    "path_has_brand_token", "has_fragment",
]

# Excluded from ML: dataset-collection artifacts, not real-world evidence.
ML_EXCLUDED = {"is_https", "has_www", "has_fragment"}
ML_FEATURES = [f for f in ALL_FEATURES if f not in ML_EXCLUDED]


def feature_vector(url: str) -> list[float]:
    d = extract_url_features(url)
    return [d[k] for k in ML_FEATURES]
