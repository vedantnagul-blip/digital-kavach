"""Normalisation helpers. Deterministic and offline (no DNS, no page fetches)."""
from __future__ import annotations
import ipaddress
import re
import unicodedata
from urllib.parse import urlsplit, urlunsplit

import tldextract

PREPROCESSING_VERSION = "1.0.0"

# Bundled public-suffix snapshot: no network lookups, works offline.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())
_WS = re.compile(r"\s+")


def normalize_message(text: str) -> str:
    """NFKC + whitespace collapse. Keep digits, currency and punctuation:
    they carry signal (amounts, OTPs, phone numbers)."""
    if text is None:
        return ""
    return _WS.sub(" ", unicodedata.normalize("NFKC", str(text))).strip()


def normalize_url(url: str) -> str:
    """Canonical, comparable URL string. Never resolves or visits the URL."""
    s = normalize_message(url)
    if not s:
        return ""
    if "://" not in s:
        s = "http://" + s            # scheme default for comparison only; NOT a safety signal
    try:
        p = urlsplit(s)
        host = (p.hostname or "").lower().rstrip(".")
        if host.startswith("xn--"):
            pass                     # keep punycode: it is itself a feature
        port = f":{p.port}" if p.port else ""
        netloc = host + port
        path = p.path or "/"
        return urlunsplit((p.scheme.lower(), netloc, path, p.query, ""))
    except ValueError:
        return s.lower()


def registered_domain(url_or_host: str) -> str:
    """eTLD+1 (pay-level domain) using the bundled public suffix list."""
    s = (url_or_host or "").strip()
    if not s:
        return ""
    if "://" in s:
        s = urlsplit(s).hostname or ""
    else:
        s = s.split("/")[0].split(":")[0]
    try:
        e = _EXTRACT(s)
        return f"{e.domain}.{e.suffix}".lower() if e.suffix else s.lower()
    except Exception:                                        # noqa: BLE001
        return s.lower()


def host_of(url: str) -> str:
    s = normalize_message(url)
    if "://" not in s:
        s = "http://" + s
    try:
        return (urlsplit(s).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def is_ip_host(url_or_host: str) -> bool:
    h = host_of(url_or_host) if "://" in url_or_host else url_or_host.split("/")[0]
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def domain_parts(url_or_host: str) -> tuple[str, str, str, str]:
    """(registered_domain, subdomain, suffix, hostname)."""
    h = host_of(url_or_host) if "://" in url_or_host else (url_or_host or "").lower().split("/")[0]
    e = _EXTRACT(h)
    reg = f"{e.domain}.{e.suffix}".lower() if e.suffix else h
    return reg, e.subdomain.lower(), e.suffix.lower(), h


def dedup_key_url(url: str) -> str:
    return normalize_url(url)


def dedup_key_message(text: str) -> str:
    return normalize_message(text).lower()
