"""Tranco top-1M popularity baseline.

IMPORTANT: a rank is evidence of popularity, NOT of safety. The risk engine uses
this only as a weak, bounded reputation signal and never as a SAFE certificate.
"""

from __future__ import annotations

import zipfile
from pathlib import Path

from config.settings import DATA
from datasets.downloaders import download
from datasets.registry import get_source
from threat_intelligence import FeedResult

ZIP = DATA / "raw" / "tranco_top1m.csv.zip"
CSV = DATA / "raw" / "top-1m.csv"


def load_ranks(path: Path | None = None, top_n: int = 1_000_000) -> dict[str, int]:
    """Return {domain: rank}. Fully offline.

    Prefers the raw daily top-1M list; falls back to the processed top-100k
    file so the project still works when large extracted files are pruned.
    """
    p = path or CSV
    if not p.exists():
        p = DATA / "processed" / "tranco_domains.csv"
    ranks: dict[str, int] = {}
    if not p.exists():
        return ranks
    with p.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.strip().split(",")
            if len(parts) < 2:
                continue
            try:
                rank = int(parts[0])
            except ValueError:
                continue  # header row of the processed CSV
            if rank > top_n:
                break
            ranks[parts[1].strip().lower()] = rank
    return ranks


def collect(*, force: bool = False, top_n: int = 1_000_000) -> FeedResult:
    spec = get_source("tranco")
    res = download(spec.download_url, ZIP, "tranco", force=force, licence_note=spec.licence)
    out = FeedResult(
        name=spec.name,
        category="popularity_baseline",
        source_url=spec.download_url,
        download=res.as_dict(),
        verification_status="publisher_list",
        confidence=0.3,
        notes="Popularity is not proof of safety. Weak reputation signal only.",
    )
    if res.status == "failed":
        out.status, out.errors = "failed", [res.error or "download failed"]
        return out.finish()
    try:
        with zipfile.ZipFile(ZIP) as z:
            member = next(n for n in z.namelist() if n.endswith(".csv"))
            # raw ZIP is left unchanged; extracted copy is a working file
            CSV.write_bytes(z.read(member))
        for domain, rank in load_ranks(top_n=top_n).items():
            out.records.append(
                {
                    "id": f"tr-{rank}",
                    "domain": domain,
                    "rank": rank,
                    "source": "Tranco daily top-1M",
                    "category": "popularity_baseline",
                    "confidence": 0.3,
                    "verification_status": "publisher_list",
                    "collected_at": out.collected_at,
                    "expires_at": "",
                    "version": "1",
                }
            )
    except (OSError, zipfile.BadZipFile, StopIteration) as exc:
        out.status, out.errors = "failed", [f"{type(exc).__name__}: {exc}"]
    return out.finish()
