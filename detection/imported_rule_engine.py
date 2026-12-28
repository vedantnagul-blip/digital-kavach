"""Adapter for the supplied rules.json schema.

Source weights are evidence strengths, not verdict severities. Matches are
aggregated once per family so multiple templates cannot inflate risk unchecked.
"""

from __future__ import annotations

import re
import unicodedata
from functools import lru_cache
from typing import Any
from urllib.parse import parse_qs, urlsplit

MAX_RULE_TEXT_CHARS = 50_000
URL_RE = re.compile(
    r"""(?i)(?:https?://|upi://|www\.)[^\s<>"']+|(?:[a-z0-9-]+\.)+[a-z]{2,63}(?:/[^\s<>"']*)?"""
)
ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"), None)
SUSPICIOUS_TLDS = {
    "xyz",
    "top",
    "click",
    "icu",
    "live",
    "work",
    "support",
    "site",
    "online",
    "shop",
    "info",
    "buzz",
    "rest",
    "country",
    "gq",
    "tk",
    "ml",
    "cf",
}
SENSITIVE_URL_WORDS = re.compile(
    r"login|log-in|verify|verification|pay(?:ment)?|kyc|account|update|secure|refund", re.I
)


def normalize_rule_text(text: str) -> str:
    return unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).casefold()


@lru_cache(maxsize=1024)
def _compile(pattern: str, flags: str) -> re.Pattern[str]:
    if len(pattern) > 512:
        raise ValueError("rule pattern exceeds 512 characters")
    flag_value = 0
    if "i" in flags:
        flag_value |= re.IGNORECASE
    if "m" in flags:
        flag_value |= re.MULTILINE
    if "s" in flags:
        flag_value |= re.DOTALL
    return re.compile(pattern, flag_value)


def _spans(pattern: str, text: str, flags: str) -> list[tuple[int, int]]:
    return [match.span() for match in _compile(pattern, flags).finditer(text)]


def _urls(text: str) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    for match in URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,!?;:)]}")
        candidate = raw if "://" in raw else "http://" + raw
        try:
            parsed = urlsplit(candidate)
            host = (parsed.hostname or "").casefold().rstrip(".")
            path = (parsed.path or "") + ("?" + parsed.query if parsed.query else "")
        except ValueError:
            continue
        if host:
            found.append((raw, host, path.casefold()))
    return found


def _claimed_upi_mismatch(text: str, urls: list[tuple[str, str, str]]) -> bool:
    claims = re.findall(
        r"(?<![a-z0-9])(hdfc|sbi|icici|axis|kotak|phonepe|paytm|google pay)(?![a-z0-9])", text, re.I
    )
    if not claims:
        return False
    for raw, _, _ in urls:
        if not raw.casefold().startswith("upi://"):
            continue
        query = parse_qs(urlsplit(raw).query)
        vpa = (query.get("pa") or [""])[0].casefold()
        payee = (query.get("pn") or [""])[0].casefold()
        for claim in claims:
            token = claim.casefold().replace(" ", "")
            if token not in vpa.replace(".", "").replace("@", "") and token not in payee.replace(
                " ", ""
            ):
                return True
    return False


def _matches(rule: dict[str, Any], text: str, urls: list[tuple[str, str, str]]) -> bool:
    kind, pattern, flags = rule.get("type"), rule.get("pattern", ""), rule.get("flags", "")
    if kind == "regex":
        return bool(_spans(pattern, text, flags))
    if kind == "keyword_proximity":
        left = _spans(pattern, text, flags)
        right = _spans(str(rule.get("secondaryPattern", "")), text, flags)
        limit = min(max(int(rule.get("proximityChars", 80)), 0), 500)
        return any(max(0, max(a[0], b[0]) - min(a[1], b[1])) <= limit for a in left for b in right)
    if kind == "url_domain_rule":
        if not urls:
            return False
        if pattern == "challan_link_not_in_allowlist":
            if not re.search(r"e[- ]?challan|challan|traffic fine|चलान|चालान", text, re.I):
                return False
            allow = [str(value).casefold().rstrip(".") for value in rule.get("allowlist", [])]
            return any(
                not any(host == domain or host.endswith("." + domain) for domain in allow)
                for _, host, _ in urls
            )
        if pattern == "any_link_with_login_or_pay_keyword":
            return any(SENSITIVE_URL_WORDS.search(raw) for raw, _, _ in urls)
        if pattern == "suspicious_tld_present":
            return any(host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS for _, host, _ in urls)
        if pattern == "http_not_https_with_sensitive_word":
            return any(
                raw.casefold().startswith("http://")
                and (SENSITIVE_URL_WORDS.search(raw) or SENSITIVE_URL_WORDS.search(text))
                for raw, _, _ in urls
            )
        return False
    if kind == "upi_rule":
        if pattern == "collect_intent_marked_as_receive":
            collect = re.search(r"collect request|payment request|upi", text, re.I)
            receive = re.search(r"receive|get money|refund|cashback|पैसे मिल|रिफंड|कैशबैक", text, re.I)
            approve = re.search(r"approve|accept|authori[sz]e|मंजूर|स्वीकार|pin", text, re.I)
            return bool(collect and receive and approve)
        if pattern == "claimed_name_mismatch":
            return _claimed_upi_mismatch(text, urls)
        return False
    if kind == "structure_rule":
        if pattern == "utr_digits_not_12":
            match = re.search(
                r"(?:utr|transaction reference|reference no\.?)[^0-9]{0,16}([0-9]{6,20})",
                text,
                re.I,
            )
            return bool(match and len(match.group(1)) != 12)
        return False
    return False


def _bank_revalidation_convergence(text: str) -> bool:
    """Recognize account-risk + verification + consequence as one behaviour.

    This deliberately returns only a moderate suspicious signal downstream:
    without a malicious link, credential request, payment demand or confirmed
    threat-intelligence hit it is not proof of fraud.
    """
    account = re.search(
        r"\b(?:bank(?:ing)?|debit card|credit card|account|financial service)\b|बैंक|खाता|कार्ड",
        text,
        re.I,
    )
    anomaly_or_restriction = re.search(
        r"unusual activity|suspicious activity|unexpected activity|revalidation|revalidate|"
        r"account restrictions|temporary restrictions|access (?:requires|needs)|"
        r"असामान्य गतिविधि|खाते पर रोक|खाते पर प्रतिबंध",
        text,
        re.I,
    )
    verification = re.search(
        r"verify|verification|confirm|confirmation|security check|identity check|"
        r"revalidat|सत्यापन|पुष्टि|पुनः सत्यापन",
        text,
        re.I,
    )
    consequence = re.search(
        r"failure to|if you fail|otherwise|to keep.{0,35}active|keep.{0,35}active|"
        r"remain active|may result in|will result in|temporary.{0,25}restrict|"
        r"will be blocked|will be suspended|अवरुद्ध|बंद हो जाएगा",
        text,
        re.I,
    )
    return bool(account and anomaly_or_restriction and verification and consequence)


def match_imported_rules(text: str, rules: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(text, str) or not text or len(text) > MAX_RULE_TEXT_CHARS:
        return []
    normalized = normalize_rule_text(text)
    urls = _urls(text)
    matches: list[dict[str, Any]] = []
    for rule in rules:
        try:
            if _matches(rule, normalized, urls):
                matches.append(
                    {
                        "rule_id": rule["id"],
                        "family": rule["family"],
                        "type": rule["type"],
                        "weight": float(rule["weight"]),
                        "description": rule.get("description", ""),
                        "localized_hint": rule.get("localizedHint", {}),
                    }
                )
        except (KeyError, TypeError, ValueError, re.error):
            # Keep malformed source records auditable without breaking scanning.
            continue
    if _bank_revalidation_convergence(normalized):
        matches.append(
            {
                "rule_id": "behaviour_bank_revalidation_convergence",
                "family": "fake_kyc",
                "type": "behavioural_convergence",
                "weight": 70.0,
                "description": "Banking/account context, anomalous activity or access restriction, verification action, and service-retention pressure converge.",
                "localized_hint": {
                    "en": "Banking access pressure combined with a request to revalidate or confirm security.",
                    "hi": "बैंकिंग एक्सेस पर दबाव और सुरक्षा की पुनः पुष्टि का अनुरोध।",
                    "mr": "बँकिंग प्रवेशावर दबाव आणि सुरक्षा पुन्हा तपासण्याची विनंती.",
                },
            }
        )
    return matches
