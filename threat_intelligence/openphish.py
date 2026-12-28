"""OpenPhish community feed.

The community tier is licensed for NON-COMMERCIAL use only. It is disabled by
default and requires OPENPHISH_ALLOW_NONCOMMERCIAL_USE=1.

Rows from this automated feed are stored as 'suspicious_unverified', never as
confirmed phishing: the publisher states the system is fully automated with no
human verification.
"""

from __future__ import annotations

from config.settings import DATA, SETTINGS
from datasets.downloaders import download
from datasets.preprocessing import normalize_url, registered_domain
from datasets.registry import get_source
from threat_intelligence import FeedResult

RAW = DATA / "raw" / "openphish_feed.txt"


def collect(*, force: bool = False, limit: int | None = None) -> FeedResult:
    spec = get_source("openphish")
    if not SETTINGS.openphish_allowed:
        return FeedResult(
            name=spec.name,
            category="suspicious_unverified",
            status="disabled",
            source_url=spec.official_url,
            verification_status="not_collected",
            errors=["OPENPHISH_ALLOW_NONCOMMERCIAL_USE != 1"],
            notes="Community feed is non-commercial use only. Set the env flag only for genuine non-commercial research.",
        ).finish()
    res = download(
        spec.download_url,
        RAW,
        "openphish",
        force=force,
        licence_note="NON-COMMERCIAL USE ONLY - openphish.com/terms.html",
    )
    out = FeedResult(
        name=spec.name,
        category="suspicious_unverified",
        source_url=spec.download_url,
        download=res.as_dict(),
        verification_status="unverified_automated",
        confidence=0.6,
        notes="Automated feed, no per-URL human verification. Suspicious, NOT confirmed phishing.",
    )
    if res.status == "failed":
        out.status, out.errors = "failed", [res.error or "download failed"]
        return out.finish()
    for i, line in enumerate(RAW.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        u = normalize_url(line.strip())
        if not u.startswith(("http://", "https://")):
            continue
        out.records.append(
            {
                "id": f"op-{i}",
                "url": u,
                "domain": registered_domain(u),
                "source": "OpenPhish community feed",
                "category": "suspicious_unverified",
                "confidence": 0.6,
                "verification_status": "unverified_automated",
                "collected_at": out.collected_at,
                "expires_at": "",
                "version": "1",
            }
        )
        if limit and len(out.records) >= limit:
            break
    return out.finish()
