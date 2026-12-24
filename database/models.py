"""SQLAlchemy schema (Phase 9). Modular: swap connection.py for another engine later.

Every table keeps provenance, timestamps, confidence, verification status and a
version. Categories stay separate: verified phishing / malware / suspicious
unverified are never merged into one undifferentiated label.
"""
from __future__ import annotations
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Float, Integer, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


class ProvenanceMixin:
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    source: Mapped[str] = mapped_column(String(200), default="")
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    verification_status: Mapped[str] = mapped_column(String(80), default="unverified")
    created_at: Mapped[datetime] = mapped_column(default=_now)
    last_verified_at: Mapped[datetime] = mapped_column(default=_now, onupdate=_now)
    expires_at: Mapped[str] = mapped_column(String(40), default="")
    version: Mapped[str] = mapped_column(String(40), default="1.0")


class Dataset(Base):
    __tablename__ = "datasets"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    official_url: Mapped[str] = mapped_column(Text, default="")
    licence: Mapped[str] = mapped_column(Text, default="")
    category: Mapped[str] = mapped_column(String(80), default="")
    file_path: Mapped[str] = mapped_column(Text, default="")
    sha256: Mapped[str] = mapped_column(String(80), default="")
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    label_definitions: Mapped[str] = mapped_column(Text, default="")
    usage_restrictions: Mapped[str] = mapped_column(Text, default="")
    collected_at: Mapped[datetime] = mapped_column(default=_now)
    last_verified_at: Mapped[datetime] = mapped_column(default=_now)
    version: Mapped[str] = mapped_column(String(40), default="1.0")


class DatasetRecord(Base, ProvenanceMixin):
    __tablename__ = "dataset_records"
    dataset_id: Mapped[str] = mapped_column(String(160), index=True)
    record_type: Mapped[str] = mapped_column(String(40), default="url")   # url | message | domain
    content: Mapped[str] = mapped_column(Text, default="")
    normalized_content: Mapped[str] = mapped_column(Text, default="", index=True)
    label: Mapped[str] = mapped_column(String(40), default="")
    language: Mapped[str] = mapped_column(String(20), default="")
    split: Mapped[str] = mapped_column(String(20), default="")            # train | test | holdout
    origin: Mapped[str] = mapped_column(String(40), default="real")       # real | synthetic


class ThreatIndicator(Base, ProvenanceMixin):
    __tablename__ = "threat_indicators"
    indicator_type: Mapped[str] = mapped_column(String(40), default="url")
    value: Mapped[str] = mapped_column(Text, default="", index=True)
    normalized_value: Mapped[str] = mapped_column(Text, default="", index=True)
    category: Mapped[str] = mapped_column(String(60), default="suspicious_unverified")
    domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    evidence_url: Mapped[str] = mapped_column(Text, default="")
    extra_json: Mapped[str] = mapped_column(Text, default="{}")


class VerifiedDomain(Base, ProvenanceMixin):
    __tablename__ = "verified_domains"
    domain: Mapped[str] = mapped_column(String(255), index=True)
    category: Mapped[str] = mapped_column(String(60), default="")
    tranco_rank: Mapped[int] = mapped_column(Integer, default=0)


class PhishingURL(Base, ProvenanceMixin):
    __tablename__ = "phishing_urls"
    url: Mapped[str] = mapped_column(Text, default="", index=True)
    domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    target: Mapped[str] = mapped_column(String(200), default="")
    evidence_url: Mapped[str] = mapped_column(Text, default="")


class MalwareURL(Base, ProvenanceMixin):
    __tablename__ = "malware_urls"
    url: Mapped[str] = mapped_column(Text, default="", index=True)
    domain: Mapped[str] = mapped_column(String(255), default="", index=True)
    threat: Mapped[str] = mapped_column(String(120), default="")
    url_status: Mapped[str] = mapped_column(String(40), default="")


class BrandDomain(Base, ProvenanceMixin):
    __tablename__ = "brand_domains"
    brand: Mapped[str] = mapped_column(String(160), default="")
    domain: Mapped[str] = mapped_column(String(255), index=True)
    category: Mapped[str] = mapped_column(String(60), default="")


class ScamPattern(Base, ProvenanceMixin):
    __tablename__ = "scam_patterns"
    category: Mapped[str] = mapped_column(String(80), index=True)
    risk_level: Mapped[str] = mapped_column(String(20), default="")
    description: Mapped[str] = mapped_column(Text, default="")
    payload_json: Mapped[str] = mapped_column(Text, default="{}")


class ScamMessage(Base, ProvenanceMixin):
    __tablename__ = "scam_messages"
    text: Mapped[str] = mapped_column(Text, default="")
    normalized_text: Mapped[str] = mapped_column(Text, default="", index=True)
    label: Mapped[str] = mapped_column(String(20), default="")
    language: Mapped[str] = mapped_column(String(20), default="")
    category: Mapped[str] = mapped_column(String(80), default="")
    origin: Mapped[str] = mapped_column(String(40), default="synthetic")


class ModelVersion(Base):
    __tablename__ = "model_versions"
    id: Mapped[str] = mapped_column(String(160), primary_key=True)
    name: Mapped[str] = mapped_column(String(120), index=True)
    version: Mapped[str] = mapped_column(String(40), default="1.0")
    algorithm: Mapped[str] = mapped_column(String(120), default="")
    feature_set: Mapped[str] = mapped_column(Text, default="")
    artifact_path: Mapped[str] = mapped_column(Text, default="")
    model_size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    training_rows: Mapped[int] = mapped_column(Integer, default=0)
    metrics_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(default=_now)
    notes: Mapped[str] = mapped_column(Text, default="")


class PredictionLog(Base):
    __tablename__ = "prediction_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    input_type: Mapped[str] = mapped_column(String(20), default="")
    verdict: Mapped[str] = mapped_column(String(20), default="")
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    confidence: Mapped[float] = mapped_column(Float, default=0.0)
    indicators_json: Mapped[str] = mapped_column(Text, default="[]")
    model_version: Mapped[str] = mapped_column(String(80), default="")
    created_at: Mapped[datetime] = mapped_column(default=_now)
    # No raw user text is stored: privacy by design.


class UpdateHistory(Base):
    __tablename__ = "update_history"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    source: Mapped[str] = mapped_column(String(120), default="")
    status: Mapped[str] = mapped_column(String(40), default="")
    version: Mapped[str] = mapped_column(String(40), default="")
    record_count: Mapped[int] = mapped_column(Integer, default=0)
    sha256: Mapped[str] = mapped_column(String(80), default="")
    error: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(default=_now)


ALL_TABLES = [Dataset, DatasetRecord, ThreatIndicator, VerifiedDomain, PhishingURL,
              MalwareURL, BrandDomain, ScamPattern, ScamMessage, ModelVersion,
              PredictionLog, UpdateHistory]
