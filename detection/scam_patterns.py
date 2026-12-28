"""Indian scam pattern engine (Phase 5/7).

Fires on combinations of behavioural indicator GROUPS, never on one word.
"""

from __future__ import annotations

from typing import Any

from detection import Signal
from detection.imported_rule_engine import match_imported_rules
from features.text_features import legitimate_guards, load_kb, match_indicators, pattern_hits


class ScamPatternEngine:
    def __init__(self, kb: dict[str, Any] | None = None):
        self.kb = kb or load_kb()
        self.pattern_count = len(self.kb["patterns"])

    def analyse(self, text: str) -> tuple[list[Signal], list[dict[str, Any]], list[str]]:
        if not text or not text.strip():
            return [], [], []
        hits = pattern_hits(text, self.kb)
        imported_hits = match_imported_rules(text, self.kb.get("imported_rules", []))
        hits.extend(
            {
                "pattern_id": hit["rule_id"],
                "category": hit["family"],
                "risk_level": "evidence_only",
                "confidence": 0.65,
                "source": "Imported rules.json v5.0.0",
                "verification_status": "unverified_rule",
                "matched_indicators": [],
                "description": hit["description"],
                "localized_hint": hit["localized_hint"],
            }
            for hit in imported_hits
        )
        inds = match_indicators(text, self.kb)
        guards = legitimate_guards(text)
        signals: list[Signal] = []
        for p in hits:
            if p.get("risk_level") == "evidence_only":
                continue
            sev = "strong" if p["risk_level"] == "critical" else "moderate"
            signals.append(
                Signal(
                    f"pattern_{p['pattern_id']}",
                    "message_behaviour",
                    sev,
                    f"{p['category']}: {p['description']}",
                    p["source"],
                    float(p["confidence"]),
                    40 if p["risk_level"] == "critical" else 25,
                )
            )
        # This four-part behavioural convergence indicates suspicious account
        # revalidation pressure, but is not proof of fraud on its own.
        behavioural_hits = [
            hit for hit in imported_hits if hit["type"] == "behavioural_convergence"
        ]
        if behavioural_hits:
            signals.append(
                Signal(
                    "bank_revalidation_convergence",
                    "message_behaviour",
                    "moderate",
                    "Bank/account context, unusual activity or access restrictions, a verification action, and pressure to keep service active converge.",
                    "Offline behavioural convergence heuristic; suspicious, not confirmed malicious",
                    0.78,
                    38.0,
                )
            )
        # Imported source weights are not severity labels. Aggregate at most
        # once per family and cap the contribution to avoid template inflation.
        imported_by_family: dict[str, float] = {}
        for hit in imported_hits:
            if hit["type"] == "behavioural_convergence":
                continue
            imported_by_family[hit["family"]] = max(
                imported_by_family.get(hit["family"], 0.0), hit["weight"]
            )
        if imported_by_family:
            family_weights = [
                min(12.0, 4.0 + weight / 15.0) for weight in imported_by_family.values()
            ]
            imported_score = min(20.0, sum(family_weights))
            family_names = ", ".join(sorted(imported_by_family))
            signals.append(
                Signal(
                    "imported_rules_behaviour",
                    "message_behaviour",
                    "moderate",
                    f"Imported rules matched {len(imported_hits)} rule(s) across {len(imported_by_family)} family/families: {family_names}.",
                    "User-supplied rules.json v5.0.0; unverified pattern evidence",
                    0.65,
                    imported_score,
                )
            )
        groups = sorted({i.group for i in inds})
        if len(groups) >= 2:
            signals.append(
                Signal(
                    "multi_group_behaviour",
                    "message_behaviour",
                    "moderate",
                    f"Multiple independent behavioural groups present: {', '.join(groups)}",
                    "Indian scam knowledge base",
                    0.7,
                    min(8 * (len(groups) - 1), 30),
                )
            )
        high_risk = {"credential", "payment", "remote_access"}
        if guards and not any(i.group in high_risk for i in inds):
            signals.append(
                Signal(
                    "legitimate_context_guard",
                    "message_behaviour",
                    "info",
                    f"Genuine-service language detected: {', '.join(guards[:3])}",
                    "Legitimate-context guard",
                    0.7,
                    -15,
                )
            )
        return signals, hits, guards
