"""Message classification engine (Phase 7): English, Hindi, Marathi.

Content risk is kept separate from sender authenticity and from any URL/domain
evidence found inside the message.
"""
from __future__ import annotations
import re
from typing import Any

from detection import Signal, DetectionResult
from detection.scam_patterns import ScamPatternEngine
from detection.url_detector import URLDetector
from datasets.preprocessing import host_of
from features.text_features import match_indicators
from models.prediction import load_model, load_metadata, predict_proba

URL_RE = re.compile(
    r"(?ix)(?<![@\w])(?:"
    r"(?:https?://|www\.)[^\s<>\"']+"
    r"|(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
    r"(?::\d{1,5})?(?:[/?#][^\s<>\"']*)?"
    r")"
)
UPI_ID_RE = re.compile(r"\b[\w.\-]{2,}@[a-z]{2,}\b", re.I)
URL_TRAILING_PUNCTUATION = ".,!?;:]}>'\""
MAX_EMBEDDED_URLS = 20


def extract_message_urls(text: str) -> list[str]:
    """Extract links from plain, bracketed, angle-bracket and Markdown text.

    Closing wrappers and sentence punctuation are excluded so malformed link
    suffixes such as ``]Note`` never reach URL parsing.
    """
    raw = text or ""
    found: list[str] = []

    # Extract Markdown destinations first: the general URL regex is greedy.
    markdown_re = re.compile(r"\[[^\]\n]*\]\((https?://[^)\s]+|www\.[^)\s]+|[^)\s]+)\)", re.I)
    markdown_spans: list[tuple[int, int]] = []
    for match in markdown_re.finditer(raw):
        candidate = match.group(1).rstrip(URL_TRAILING_PUNCTUATION)
        if candidate and candidate not in found:
            found.append(candidate)
        markdown_spans.append(match.span())

    # Mask Markdown constructs so visible labels are not mistaken for links.
    chars = list(raw)
    for start, end in markdown_spans:
        chars[start:end] = " " * (end - start)
    remaining = "".join(chars)

    for match in URL_RE.finditer(remaining):
        candidate = match.group(0).rstrip(URL_TRAILING_PUNCTUATION)
        while candidate.endswith(")") and candidate.count("(") < candidate.count(")"):
            candidate = candidate[:-1]
        if candidate and candidate not in found:
            found.append(candidate)
    return found


def _sender_assessment(sender: str | None) -> tuple[str, list[Signal]]:
    """Informational only: NEVER folded into message-content risk."""
    if not sender:
        return "unknown", []
    s = sender.strip()
    if re.fullmatch(r"[A-Z]{2,6}[0-9]?[A-Z]{0,2}", s):
        return "unverified_sender_id", [Signal("sender_id_unverified", "sender_authenticity", "weak",
                                              f"Sender ID '{s}' cannot be authenticated offline (SMS sender IDs are spoofable).",
                                              "Sender assessment", 0.4, 0)]
    if re.fullmatch(r"\+?\d{8,15}", s):
        return "personal_number", [Signal("sender_personal_number", "sender_authenticity", "weak",
                                         "Sender is a raw phone number; verify independently before trusting any request.",
                                         "Sender assessment", 0.4, 0)]
    return "unverified", [Signal("sender_unverified", "sender_authenticity", "weak",
                                 "Sender identity cannot be verified offline.", "Sender assessment", 0.4, 0)]


class MessageDetector:
    def __init__(self, patterns: ScamPatternEngine | None = None,
                 url_detector: URLDetector | None = None, model_name: str = "message_model"):
        self.patterns = patterns or ScamPatternEngine()
        self.urls = url_detector or URLDetector()
        self.model = load_model(model_name)
        self.model_meta = load_metadata(model_name)
        self.model_version = self.model_meta.get("version", "none") if self.model else "none"

    def analyse(self, text: str, sender: str | None = None) -> DetectionResult:
        """Analyse message content without allowing malformed input to escape."""
        try:
            return self._analyse(text, sender=sender)
        except Exception as exc:  # noqa: BLE001 - untrusted text must never crash analysis
            return DetectionResult(
                "message", text if isinstance(text, str) else "",
                [Signal("ERROR_HANDLED", "input_error", "info",
                        f"Message analysis could not complete ({type(exc).__name__}).",
                        "Message analysis exception boundary", 0.0, 0.0)],
                {"valid": False, "error_type": type(exc).__name__},
            )

    def _analyse(self, text: str, sender: str | None = None) -> DetectionResult:
        raw = text or ""
        signals: list[Signal] = []
        details: dict[str, Any] = {"valid": bool(raw.strip())}
        if not raw.strip():
            signals.append(Signal("empty_input", "input", "weak",
                                  "Empty message; nothing to analyse.", "Input validator", 1.0, 0))
            return DetectionResult("message", "", signals, details)

        # 1) Behavioural pattern evidence.
        pat_signals, hits, guards = self.patterns.analyse(raw)
        signals.extend(pat_signals)
        details["pattern_matches"] = [p["pattern_id"] for p in hits]
        details["legitimate_context_guards"] = guards

        inds = match_indicators(raw)
        details["indicator_groups"] = sorted({i.group for i in inds})
        high_risk_groups = {"credential", "payment", "remote_access"}
        details["high_risk_group_present"] = any(i.group in high_risk_groups for i in inds)

        # 2) Optional offline text model.
        if self.model is not None:
            p = predict_proba(self.model, [raw])
            details["ml_score"] = round(float(p[0]), 4)
            details["ml_note"] = "Model output is a risk signal, not a guaranteed probability of fraud."
            if details["ml_score"] >= 0.75:
                signals.append(Signal("ml_message_high", "ml", "moderate",
                                      "The offline message model rates this text as scam-like.",
                                      f"Offline message model {self.model_version}", 0.6, 20))
        else:
            details["ml_score"] = None

        # 3) Links embedded in the message: separate URL/domain evidence.
        found = extract_message_urls(raw)
        details["embedded_urls"] = found
        urls_to_analyse = found[:MAX_EMBEDDED_URLS]
        details["embedded_urls_analysed"] = len(urls_to_analyse)
        details["embedded_urls_omitted"] = max(0, len(found) - len(urls_to_analyse))
        for u in urls_to_analyse:
            target = u if u.lower().startswith(("http://", "https://")) else "http://" + u
            r = self.urls.analyse(target)
            for s in r.signals:
                signals.append(Signal(f"embedded_{s.id}", "embedded_url", s.severity,
                                      f"[link in message] {s.description}", s.source,
                                      s.confidence, s.weight))

        if details["embedded_urls_omitted"]:
            signals.append(Signal(
                "embedded_url_analysis_truncated", "embedded_url", "moderate",
                f"Message contains {details['embedded_urls_omitted']} additional link(s) beyond the analysis limit of {MAX_EMBEDDED_URLS}; those links were not analysed.",
                "Message URL analysis limit", 0.8, 8,
            ))

        # Narrow e-challan convergence rule: only fires when traffic/challan
        # impersonation, legal/payment pressure, and a fake-government link all
        # occur together. This is a synthetic regression rule, not a verified
        # incident signature or a blanket rule against genuine challan notices.
        text_low = raw.lower()
        challan_context = bool(re.search(r"e[- ]?challan|traffic police|traffic fine|vehicle challan", text_low))
        legal_pressure = bool(re.search(r"final legal notice|legal action|court action|arrest warrant", text_low))
        payment_pressure = bool(re.search(r"pay (?:immediately|now|the challan|the fine)|pending challan", text_low))
        fake_gov_link = any(s.id == "embedded_fake_government_domain" for s in signals)
        if challan_context and legal_pressure and payment_pressure and fake_gov_link:
            signals.append(Signal("pattern_IN-ECHALLAN-001", "message_behaviour", "strong",
                                  "E-challan authority wording, legal/payment pressure, and a non-government link converge.",
                                  "Synthetic regression rule from the user-provided template; unverified",
                                  0.9, 50))
            details["indicator_groups"] = sorted(set(details["indicator_groups"])
                                                  | {"impersonation", "pressure", "payment", "link"})

        # Cross-check named-brand claims against the destination. A claim plus
        # pressure/identity verification and a hostname outside that brand's
        # curated domains is a high-risk convergence rule (not a brand-only hit).
        records = self.urls.domains.brands.official_domains
        claimed_records = []
        for record in records:
            if not isinstance(record, dict) or record.get("verification_status") != "curated_official_reference":
                continue
            aliases = [str(a).lower() for a in record.get("aliases", [])]
            brand_name = str(record.get("brand", "")).lower()
            candidates = aliases + ([brand_name] if brand_name else [])
            if any(re.search(r"(?<![a-z0-9])" + re.escape(alias) + r"(?![a-z0-9])", text_low)
                   for alias in candidates if len(alias.strip()) >= 3):
                claimed_records.append(record)
        mismatched_brand_link = False
        for link in urls_to_analyse:
            host = host_of(link)
            if not host:
                continue
            if any(not (host == str(record.get("domain", "")).lower()
                        or host.endswith("." + str(record.get("domain", "")).lower()))
                   for record in claimed_records):
                mismatched_brand_link = bool(claimed_records)
                if mismatched_brand_link:
                    break
        behavior_groups = {hit.group for hit in inds}
        pressured_verification = ("pressure" in behavior_groups and "verification" in behavior_groups)
        anti_fraud_warning = bool(guards) and not any(hit.group in {"payment", "credential"} for hit in inds)
        if mismatched_brand_link and pressured_verification and not anti_fraud_warning:
            signals.append(Signal("pattern_BRAND-LINK-001", "message_behaviour", "strong",
                                  "A named brand is paired with pressure/identity verification and a link outside its curated official domain.",
                                  "Offline brand-domain cross-check; curated reference, not a feed verdict",
                                  0.92, 55))
            details["indicator_groups"] = sorted(set(details["indicator_groups"])
                                                  | {"impersonation", "pressure", "verification", "link"})

        if UPI_ID_RE.search(raw) and any(i.group == "payment" for i in inds):
            signals.append(Signal("upi_id_with_payment_pressure", "message_behaviour", "weak",
                                  "A UPI ID appears together with payment-related pressure.",
                                  "Message analysis", 0.6, 5))

        # 4) Sender authenticity: kept as its own dimension, never scored as content.
        auth, auth_signals = _sender_assessment(sender)
        details["sender_authenticity"] = auth
        details["sender_evidence"] = [s.as_dict() for s in auth_signals]
        return DetectionResult("message", raw, signals, details)
