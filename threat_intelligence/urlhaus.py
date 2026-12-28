"""URLhaus malware-URL feed.

Keyless downloads are retired (verified HTTP 410 on 2026-12-14). This collector
ships DISABLED and only activates with URLHAUS_AUTH_KEY plus an explicit
confirmation that the intended use complies with abuse.ch / Spamhaus terms.

URLhaus is a MALWARE feed. Its rows are never labelled 'phishing'.
"""

from __future__ import annotations

import csv

from config.logging_config import get_logger
from config.settings import DATA, SETTINGS
from datasets.downloaders import download
from datasets.preprocessing import normalize_url, registered_domain
from datasets.registry import get_source
from threat_intelligence import FeedResult

log = get_logger("ti.urlhaus")
RAW = DATA / "raw" / "urlhaus_recent.csv"


def collect(*, force: bool = False, limit: int | None = None) -> FeedResult:
    spec = get_source("urlhaus")
    key = SETTINGS.urlhaus_auth_key
    if not key:
        return FeedResult(
            name=spec.name,
            category="malware_urls",
            status="disabled",
            source_url=spec.official_url,
            verification_status="not_collected",
            confidence=0.0,
            errors=["URLHAUS_AUTH_KEY not set. Keyless URLhaus downloads return HTTP 410."],
            notes="No URLhaus data was collected. Free tier: not-for-profit fair use; commercial use may need a paid subscription; AI-training rights require written confirmation.",
        ).finish()

    real_url = f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
    safe_url = "https://urlhaus-api.abuse.ch/v2/files/exports/<AUTH_KEY>/recent.csv"
    res = download(real_url, RAW, "urlhaus", force=force)
    res.url = safe_url  # redact credential before it can reach any report
    out = FeedResult(
        name=spec.name,
        category="malware_urls",
        source_url=safe_url,
        download=res.as_dict(),
        verification_status="feed_reported",
        confidence=0.9,
        notes="Malware distribution URLs only. Compromised legitimate sites occur in this feed.",
    )
    if res.status == "failed":
        out.status, out.errors = "failed", [res.error or "download failed"]
        return out.finish()
    try:
        with RAW.open(encoding="utf-8", errors="replace", newline="") as f:
            reader = csv.DictReader(line for line in f if not line.startswith("#"))
            for row in reader:
                u = normalize_url(row.get("url", ""))
                if not u:
                    continue
                out.records.append(
                    {
                        "id": f"uh-{row.get('id', row.get('urlhash', ''))}",
                        "url": u,
                        "domain": registered_domain(u),
                        "source": "URLhaus",
                        "category": "malware_urls",
                        "confidence": 0.9,
                        "verification_status": "feed_reported",
                        "threat": row.get("threat", ""),
                        "url_status": row.get("url_status", ""),
                        "collected_at": out.collected_at,
                        "expires_at": "",
                        "version": "1",
                    }
                )
                if limit and len(out.records) >= limit:
                    break
    except (OSError, csv.Error) as exc:
        out.status, out.errors = "failed", [f"{type(exc).__name__}: {exc}"]
    return out.finish()
