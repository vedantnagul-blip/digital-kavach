"""Indian scam pattern engine (Phase 5/7).

Fires on combinations of behavioural indicator GROUPS, never on one word.
"""
from __future__ import annotations
from typing import Any

from features.text_features import (legitimate_guards, load_kb, match_indicators,
                                    pattern_hits)
from detection import Signal


class ScamPatternEngine:
    def __init__(self, kb: dict[str, Any] | None = None):
        self.kb = kb or load_kb()
        self.pattern_count = len(self.kb["patterns"])

    def analyse(self, text: str) -> tuple[list[Signal], list[dict[str, Any]], list[str]]:
        if not text or not text.strip():
            return [], [], []
        hits = pattern_hits(text, self.kb)
        inds = match_indicators(text, self.kb)
        guards = legitimate_guards(text)
        signals: list[Signal] = []
        for p in hits:
            sev = "strong" if p["risk_level"] == "critical" else "moderate"
            signals.append(Signal(f"pattern_{p['pattern_id']}", "message_behaviour", sev,
                                  f"{p['category']}: {p['description']}",
                                  p["source"], float(p["confidence"]),
                                  40 if p["risk_level"] == "critical" else 25))
        groups = sorted({i.group for i in inds})
        if len(groups) >= 2:
            signals.append(Signal("multi_group_behaviour", "message_behaviour", "moderate",
                                  f"Multiple independent behavioural groups present: {', '.join(groups)}",
                                  "Indian scam knowledge base", 0.7, min(8 * (len(groups) - 1), 30)))
        high_risk = {"credential", "payment", "remote_access"}
        if guards and not any(i.group in high_risk for i in inds):
            signals.append(Signal("legitimate_context_guard", "message_behaviour", "info",
                                  f"Genuine-service language detected: {', '.join(guards[:3])}",
                                  "Legitimate-context guard", 0.7, -15))
        return signals, hits, guards
