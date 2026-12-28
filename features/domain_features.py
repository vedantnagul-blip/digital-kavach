"""Domain / brand-impersonation features. Pure string analysis, offline.

Rules enforced:
  * Only the HOSTNAME is compared with official domains. A brand name in the
    URL path is ignored (https://news.example/sbi-results is not impersonation).
  * Exact official-domain match is a *safety* signal, not a guarantee.
  * Unknown domains are NOT automatically phishing.
  * Suspicious lookalikes are reported as evidence, never as 'confirmed scam'.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any
from urllib.parse import urlsplit

from datasets.preprocessing import domain_parts, registered_domain

CONFUSABLES = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
    "ѕ": "s",
    "ԁ": "d",
    "ɑ": "a",
    "ο": "o",
    "ρ": "p",
    "ν": "v",
    "τ": "t",
    "ι": "i",
    "κ": "k",
    "Ι": "i",
    "Α": "a",
    "Ε": "e",
    "Ο": "o",
    "Ρ": "p",
    "С": "c",
}
COMMON_LABELS = frozenset(
    (
        "www",
        "com",
        "net",
        "org",
        "co",
        "in",
        "example",
        "test",
        "gov",
        "nic",
        "edu",
        "ac",
        "info",
        "site",
        "web",
        "app",
        "login",
    )
)
BRAND_KEYWORDS = frozenset(
    (
        "verify",
        "secure",
        "update",
        "support",
        "login",
        "kyc",
        "bank",
        "reward",
        "offer",
        "customer",
        "care",
        "helpdesk",
        "online",
        "netbanking",
        "refund",
        "redelivery",
        "billing",
    )
)


def fold_homoglyphs(s: str) -> str:
    s = s.lower()
    s = "".join(CONFUSABLES.get(c, c) for c in s)
    return s.replace("rn", "m").replace("vv", "w").replace("|", "l")


def levenshtein(a: str, b: str, max_dist: int = 4) -> int:
    if abs(len(a) - len(b)) > max_dist:
        return max_dist + 1
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        if min(cur) > max_dist:
            return max_dist + 1
        prev = cur
    return prev[-1]


@dataclass
class BrandMatch:
    kind: str  # official | deceptive_subdomain | typosquat | homoglyph | brand_plus_keyword | punycode
    brand: str = ""
    official_domain: str = ""
    observed_domain: str = ""
    similarity: float = 0.0
    severity: str = "info"  # info | weak | moderate | strong
    evidence: str = ""
    confidence: float = 0.0

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _brand_token(official: str) -> str:
    reg = registered_domain(official)
    return reg.split(".")[0] if reg else official


def analyse_brand(url_or_host: str, official_domains: list[dict[str, Any]]) -> list[BrandMatch]:
    host = (url_or_host or "").lower().strip()
    if "://" in host:
        host = (urlsplit(host).hostname or "").lower()
    host = host.split("/")[0].split(":")[0]
    if not host:
        return []
    reg, sub, suffix, _ = domain_parts(host)
    labels = [x for x in re.split(r"[.\-_]", host) if x]
    out: list[BrandMatch] = []
    # Exact tokens of other official brands must not be treated as lookalikes.
    official_tokens = {
        _brand_token((r["domain"] if isinstance(r, dict) else str(r)).lower())
        for r in official_domains
    }

    for rec in official_domains:
        off = (rec["domain"] if isinstance(rec, dict) else str(rec)).lower()
        brand = rec.get("brand", off) if isinstance(rec, dict) else off
        off_reg = registered_domain(off)
        reviewed = not isinstance(rec, dict) or rec.get("verification_status") in {
            "curated_official_reference",
            "reviewed_official",
        }
        if (host == off or host.endswith("." + off) or reg == off_reg) and reviewed:
            out.append(
                BrandMatch(
                    "official",
                    brand,
                    off,
                    reg,
                    1.0,
                    "info",
                    f"Exact match with curated official domain '{off}'.",
                    0.8,
                )
            )
            continue
        token = _brand_token(off)
        if not token or len(token) < 3:
            continue
        folded_token = fold_homoglyphs(token)

        # 1) Character substitution / homoglyph / typosquat on any host label.
        #    Short tokens (e.g. "sbi", "rbi") are excluded here: edit distance on
        #    3-character strings produces far too many false positives.
        matched = False
        # Exact confusable-fold match is safe even for 3-letter brands (sb1 -> sbi).
        for lbl in labels:
            if lbl in COMMON_LABELS:
                continue
            if fold_homoglyphs(lbl) == folded_token and lbl != folded_token:
                out.append(
                    BrandMatch(
                        "homoglyph",
                        brand,
                        off,
                        reg,
                        0.95,
                        "strong",
                        f"Hostname label '{lbl}' becomes official brand token "
                        f"'{folded_token}' after confusable folding.",
                        0.9,
                    )
                )
                matched = True
                break
        if not matched:
            best, best_label = 99, ""
            max_dist = 1 if len(token) < 5 else 2  # short tokens: strict distance only
            for lbl in labels:
                if lbl in COMMON_LABELS or abs(len(lbl) - len(folded_token)) > max_dist:
                    continue
                fl = fold_homoglyphs(lbl)
                if len(token) < 5 and fl in official_tokens:
                    continue  # e.g. label "sbi" is not a typo of "rbi"
                d = levenshtein(fl, folded_token, max_dist=max_dist)
                if d < best:
                    best, best_label = d, lbl
            if 0 < best <= max_dist:
                kind = "homoglyph" if fold_homoglyphs(best_label) != best_label else "typosquat"
                out.append(
                    BrandMatch(
                        kind,
                        brand,
                        off,
                        reg,
                        round(1 - best / max(len(folded_token), 1), 3),
                        "strong",
                        f"Hostname label '{best_label}' is edit distance {best} from official "
                        f"'{off}' after confusable folding.",
                        0.85,
                    )
                )
                matched = True
        if matched:
            continue

        # 2) Brand token in a label of an unrelated domain (deceptive subdomain).
        if token in labels and reg != off_reg:
            out.append(
                BrandMatch(
                    "deceptive_subdomain",
                    brand,
                    off,
                    reg,
                    0.7,
                    "strong",
                    f"Brand token '{token}' appears as a hostname label of unrelated domain '{host}'.",
                    0.85,
                )
            )
            continue

        # 3) Brand token fused with a lure keyword in a label.
        lure = next((k for k in BRAND_KEYWORDS if k in labels), "")
        fused = next((lbl for lbl in labels if token in lbl and lbl != token), "")
        if lure and fused:
            out.append(
                BrandMatch(
                    "brand_plus_keyword",
                    brand,
                    off,
                    reg,
                    0.75,
                    "moderate",
                    f"Brand token inside '{fused}' combined with lure keyword '{lure}'.",
                    0.7,
                )
            )
    if "xn--" in host:
        out.append(
            BrandMatch(
                "punycode",
                "",
                "",
                reg,
                0.0,
                "moderate",
                "Hostname uses punycode; internationalised domains are used for homoglyph lookalikes.",
                0.6,
            )
        )

    # An exact official-domain match overrides any incidental lookalike signal.
    if any(m.kind == "official" for m in out):
        out = [m for m in out if m.kind == "official"]

    seen, unique = set(), []
    for m in out:
        key = (m.kind, m.brand, m.observed_domain)
        if key not in seen:
            seen.add(key)
            unique.append(m)
    return unique
