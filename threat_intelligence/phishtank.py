"""PhishTank 'online-valid' feed: community-verified, currently online phishes."""

from __future__ import annotations

import csv

from config.logging_config import get_logger
from config.settings import DATA, SETTINGS
from datasets.downloaders import download
from datasets.preprocessing import normalize_url, registered_domain
from datasets.registry import get_source
from threat_intelligence import FeedResult

log = get_logger("ti.phishtank")
RAW = DATA / "raw" / "phishtank_online_valid.csv"


def collect(*, force: bool = False, limit: int | None = None) -> FeedResult:
    spec = get_source("phishtank")
    url = spec.download_url
    headers = {}
    if SETTINGS.phishtank_app_key:
        # Key goes in the path, per publisher docs. Never logged or written to reports.
        url = f"https://data.phishtank.com/data/{SETTINGS.phishtank_app_key}/online-valid.csv"
        public_url = "https://data.phishtank.com/data/<APP_KEY>/online-valid.csv"
    else:
        public_url = url
    res = download(
        url, RAW, "phishtank", force=force, headers=headers, licence_note=spec.usage_restrictions
    )
    out = FeedResult(
        name=spec.name,
        category="verified_phishing",
        source_url=public_url,
        download={**res.as_dict(), "url": public_url},
        verification_status="community_verified",
        confidence=0.95,
        notes="Only verified=yes AND online=yes rows are accepted. Absence from this feed is not evidence of safety.",
    )
    if res.status == "failed":
        out.status, out.errors = "failed", [res.error or "download failed"]
        return out.finish()
    try:
        with RAW.open(encoding="utf-8", errors="replace", newline="") as f:
            for row in csv.DictReader(f):
                if (
                    row.get("verified", "").lower() != "yes"
                    or row.get("online", "").lower() != "yes"
                ):
                    continue
                u = normalize_url(row.get("url", ""))
                if not u:
                    continue
                out.records.append(
                    {
                        "id": f"pt-{row.get('phish_id', '')}",
                        "url": u,
                        "domain": registered_domain(u),
                        "source": "PhishTank online-valid",
                        "category": "verified_phishing",
                        "confidence": 0.95,
                        "verification_status": "community_verified",
                        "submission_time": row.get("submission_time", ""),
                        "verification_time": row.get("verification_time", ""),
                        "target": row.get("target", ""),
                        "evidence_url": row.get("phish_detail_url", ""),
                        "collected_at": out.collected_at,
                        "expires_at": "",
                        "version": "1",
                    }
                )
                if limit and len(out.records) >= limit:
                    break
    except (OSError, csv.Error) as exc:
        out.errors.append(f"{type(exc).__name__}: {exc}")
        out.status = "failed"
    return out.finish()
