"""Data access layer + in-memory threat index used by the offline detectors."""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC
from typing import Any

from sqlalchemy import func, select

from config.settings import DATA, KB, SETTINGS
from database.connection import get_session, init_db
from database.models import (
    BrandDomain,
    Dataset,
    DatasetRecord,
    MalwareURL,
    ModelVersion,
    PhishingURL,
    PredictionLog,
    ScamMessage,
    ScamPattern,
    ThreatIndicator,
    UpdateHistory,
    VerifiedDomain,
)
from datasets.preprocessing import normalize_url, registered_domain


def stable_id(prefix: str, value: str) -> str:
    import hashlib

    return f"{prefix}-{hashlib.sha256(value.encode('utf-8')).hexdigest()[:24]}"


class Repository:
    def init(self) -> list[str]:
        return init_db()

    def upsert_dataset(
        self, key: str, spec: dict[str, Any], file_path: str, sha256: str, record_count: int
    ) -> None:
        with get_session() as s:
            obj = s.get(Dataset, key)
            if obj is None:
                obj = Dataset(id=key)
            obj.name, obj.official_url, obj.licence = (
                spec["name"],
                spec["official_url"],
                spec["licence"],
            )
            obj.category, obj.file_path, obj.sha256 = spec["category"], file_path, sha256
            obj.record_count, obj.label_definitions = record_count, spec["label_definitions"]
            obj.usage_restrictions = spec["usage_restrictions"]
            obj.version = "1.0"
            s.add(obj)

    def bulk_threat_indicators(self, records: Iterable[dict[str, Any]]) -> int:
        """Fast idempotent bulk upsert via SQLite executemany."""
        rows = []
        for r in records:
            is_url = "url" in r
            value = r.get("url", r.get("domain", ""))
            rows.append(
                {
                    "id": r.get("id") or stable_id("ti", value),
                    "indicator_type": "url" if is_url else "domain",
                    "value": value,
                    "normalized_value": normalize_url(value) if is_url else value.lower(),
                    "category": r.get("category", "suspicious_unverified"),
                    "domain": r.get("domain", ""),
                    "source": r.get("source", ""),
                    "confidence": float(r.get("confidence", 0.0)),
                    "verification_status": r.get("verification_status", "unverified"),
                    "evidence_url": r.get("evidence_url", ""),
                    "expires_at": r.get("expires_at", ""),
                    "last_verified_at": r.get("verified_at") or r.get("collected_at") or "",
                    "extra_json": json.dumps(
                        {
                            k: v
                            for k, v in r.items()
                            if k
                            not in (
                                "url",
                                "domain",
                                "category",
                                "source",
                                "confidence",
                                "verification_status",
                                "id",
                                "expires_at",
                                "verified_at",
                                "collected_at",
                            )
                        },
                        ensure_ascii=False,
                        default=str,
                    ),
                    "version": r.get("version", "1.0"),
                }
            )
        return bulk_replace(ThreatIndicator, rows)

    def bulk_verified_domains(self, records: Iterable[dict[str, Any]]) -> int:
        n = 0
        with get_session() as s:
            for r in records:
                d = r["domain"].lower()
                key = stable_id("vd", d)
                obj = s.get(VerifiedDomain, key)
                if obj is None:
                    obj = VerifiedDomain(id=key)
                    s.add(obj)
                obj.domain, obj.category = d, r.get("category", "")
                obj.tranco_rank = int(r.get("tranco_rank") or 0)
                obj.source = r.get("source", "")
                obj.confidence = float(r.get("confidence", 0.8))
                obj.verification_status = r.get("verification_status", "curated_official_reference")
                obj.version = r.get("version", "1.0")
                n += 1
        return n

    def bulk_brand_domains(self, records: Iterable[dict[str, Any]]) -> int:
        n = 0
        with get_session() as s:
            for r in records:
                key = stable_id("bd", r["brand"] + r["domain"])
                obj = s.get(BrandDomain, key)
                if obj is None:
                    obj = BrandDomain(id=key)
                    s.add(obj)
                obj.brand, obj.domain, obj.category = r["brand"], r["domain"], r.get("category", "")
                obj.source = r.get("source", "")
                obj.confidence = float(r.get("confidence", 0.8))
                obj.verification_status = r.get("verification_status", "curated_official_reference")
                obj.version = r.get("version", "1.0")
                n += 1
        return n

    def bulk_scam_patterns(self, patterns: Iterable[dict[str, Any]]) -> int:
        n = 0
        with get_session() as s:
            for p in patterns:
                obj = s.get(ScamPattern, p["id"])
                if obj is None:
                    obj = ScamPattern(id=p["id"])
                    s.add(obj)
                obj.category, obj.risk_level = p["category"], p["risk_level"]
                obj.description = p["description"]
                obj.payload_json = json.dumps(p, ensure_ascii=False)
                obj.source, obj.confidence = p["source"], float(p["confidence"])
                obj.verification_status = p["verification_status"]
                obj.version = p.get("version", "1.0")
                n += 1
        return n

    def bulk_scam_messages(self, rows: Iterable[dict[str, Any]]) -> int:
        n = 0
        with get_session() as s:
            for r in rows:
                key = stable_id("sm", r["text"])
                obj = s.get(ScamMessage, key)
                if obj is None:
                    obj = ScamMessage(id=key)
                    s.add(obj)
                obj.text, obj.normalized_text = r["text"], r["text"].strip().lower()
                obj.label, obj.language = r["label"], r.get("language", "")
                obj.category, obj.origin = r.get("category", ""), r.get("origin", "synthetic")
                obj.source = (
                    "Digital Kavach synthetic corpus"
                    if obj.origin == "synthetic"
                    else r.get("source", "")
                )
                obj.confidence = 0.5 if obj.origin == "synthetic" else 0.9
                obj.verification_status = (
                    "synthetic" if obj.origin == "synthetic" else "labelled_dataset"
                )
                obj.version = "1.0"
                n += 1
        return n

    def log_update(
        self, source: str, status: str, count: int, sha: str = "", error: str = ""
    ) -> None:
        with get_session() as s:
            s.add(
                UpdateHistory(
                    source=source,
                    status=status,
                    version="1.0",
                    record_count=count,
                    sha256=sha,
                    error=error[:500],
                )
            )

    def log_prediction(
        self,
        input_type: str,
        verdict: str,
        score: float,
        confidence: float,
        indicators: list[dict[str, Any]],
        model_version: str,
    ) -> None:
        with get_session() as s:
            s.add(
                PredictionLog(
                    input_type=input_type,
                    verdict=verdict,
                    risk_score=score,
                    confidence=confidence,
                    indicators_json=json.dumps(indicators, ensure_ascii=False)[:8000],
                    model_version=model_version,
                )
            )

    def counts(self) -> dict[str, int]:
        out = {}
        with get_session() as s:
            for name, model in (
                ("datasets", Dataset),
                ("dataset_records", DatasetRecord),
                ("threat_indicators", ThreatIndicator),
                ("verified_domains", VerifiedDomain),
                ("phishing_urls", PhishingURL),
                ("malware_urls", MalwareURL),
                ("brand_domains", BrandDomain),
                ("scam_patterns", ScamPattern),
                ("scam_messages", ScamMessage),
                ("model_versions", ModelVersion),
                ("prediction_logs", PredictionLog),
                ("update_history", UpdateHistory),
            ):
                out[name] = int(s.scalar(select(func.count()).select_from(model)) or 0)
        return out


def bulk_replace(model, rows: list[dict[str, Any]], chunk: int = 2000) -> int:
    """Fast idempotent bulk upsert using raw SQLite executemany.

    SQLAlchemy's insertmanyvalues on multi-thousand-row batches is extremely
    slow on this schema; executemany is ~100x faster and keeps the whole
    update inside a single transaction.
    """
    if not rows:
        return 0
    import sqlite3
    from datetime import datetime

    now = datetime.now(UTC).isoformat()
    defaults = {
        "source": "",
        "confidence": 0.0,
        "verification_status": "unverified",
        "created_at": now,
        "last_verified_at": now,
        "expires_at": "",
        "version": "1.0",
        "expires": "",
        "language": "",
        "split": "",
        "origin": "real",
        "label": "",
        "category": "",
        "record_type": "url",
        "content": "",
        "normalized_content": "",
        "text": "",
        "normalized_text": "",
    }
    table = model.__tablename__
    con = sqlite3.connect(SETTINGS.resolved_db_path(), timeout=30)
    try:
        cols = [r[1] for r in con.execute(f"PRAGMA table_info({table})")]
        placeholders = ",".join("?" for _ in cols)
        sql = f"INSERT OR REPLACE INTO {table} ({','.join(cols)}) VALUES ({placeholders})"
        tuples = [tuple(row.get(c, defaults.get(c, "")) for c in cols) for row in rows]
        with con:
            for i in range(0, len(tuples), chunk):
                con.executemany(sql, tuples[i : i + chunk])
    finally:
        con.close()
    return len(rows)


@dataclass
class ThreatIndex:
    """Offline lookup index. Built from SQLite when available, else from the
    processed CSV/JSON artifacts. No network access at scan time."""

    phishing_urls: dict[str, dict[str, Any]] = field(default_factory=dict)
    malware_urls: dict[str, dict[str, Any]] = field(default_factory=dict)
    suspicious_urls: dict[str, dict[str, Any]] = field(default_factory=dict)
    phishing_domains: set[str] = field(default_factory=set)
    malware_domains: set[str] = field(default_factory=set)
    tranco_ranks: dict[str, int] = field(default_factory=dict)
    official_domains: list[dict[str, Any]] = field(default_factory=list)
    verified_domains: set[str] = field(default_factory=set)

    @classmethod
    def load(cls, db_available: bool = True) -> ThreatIndex:
        idx = cls()
        kb_path = KB / "brand_domains.json"
        if kb_path.exists():
            idx.official_domains = json.loads(kb_path.read_text(encoding="utf-8"))["records"]
        vd_path = KB / "verified_domains.json"
        if vd_path.exists():
            idx.verified_domains = {
                r["domain"].lower()
                for r in json.loads(vd_path.read_text(encoding="utf-8"))["records"]
            }
        rank_path = DATA / "raw" / "top-1m.csv"
        if not rank_path.exists():
            rank_path = DATA / "processed" / "tranco_domains.csv"
        if rank_path.exists():
            with rank_path.open(encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.strip().split(",")
                    if len(parts) == 2 and parts[0].isdigit():
                        idx.tranco_ranks[parts[1].strip().lower()] = int(parts[0])
        if db_available:
            # Direct SQLite read: 40k+ ORM objects are prohibitively slow here.
            try:
                import sqlite3

                con = sqlite3.connect(SETTINGS.resolved_db_path(), timeout=10)
                q = (
                    "SELECT indicator_type, normalized_value, value, category, source, confidence, "
                    "evidence_url, verification_status, domain FROM threat_indicators"
                )
                for kind, key, value, category, source, conf, ev, status, dom in con.execute(q):
                    # A PhishTank/URLhaus URL record proves something about that
                    # exact URL, not every page hosted by its registered domain.
                    # Promote to a domain-level indicator only when the source
                    # explicitly supplied a domain indicator (indicator_type=domain).
                    kind = (kind or "").lower()
                    if not kind:
                        kind = (
                            "url"
                            if str(key or value).lower().startswith(("http://", "https://"))
                            else "domain"
                        )
                    if kind == "url":
                        key = key or normalize_url(value)
                        target = {
                            "verified_phishing": idx.phishing_urls,
                            "malware_urls": idx.malware_urls,
                            "suspicious_unverified": idx.suspicious_urls,
                        }.get(category)
                        if target is not None and key:
                            target[key] = {
                                "category": category,
                                "source": source,
                                "confidence": conf,
                                "evidence_url": ev,
                                "verification_status": status,
                            }
                    elif kind == "domain":
                        domain = registered_domain(value or dom or key or "")
                        if domain and category in ("verified_phishing", "verified_phishing_domain"):
                            idx.phishing_domains.add(domain)
                        elif domain and category in ("malware_urls", "malware_domain"):
                            idx.malware_domains.add(domain)
                con.close()
            except Exception:  # noqa: BLE001 - DB is optional offline
                pass
        return idx

    def lookup(self, url: str) -> dict[str, dict[str, Any]]:
        key = normalize_url(url)
        dom = registered_domain(key)
        found = {}
        for name, table in (
            ("verified_phishing", self.phishing_urls),
            ("malware_urls", self.malware_urls),
            ("suspicious_unverified", self.suspicious_urls),
        ):
            hit = table.get(key)
            if hit:
                found[name] = hit
        if dom in self.phishing_domains and "verified_phishing" not in found:
            found["verified_phishing_domain"] = {
                "category": "verified_phishing_domain",
                "source": "Explicit verified domain indicator",
                "confidence": 0.75,
            }
        if dom in self.malware_domains and "malware_urls" not in found:
            found["malware_domain"] = {
                "category": "malware_domain",
                "source": "Explicit malware domain indicator",
                "confidence": 0.7,
            }
        return found
