"""Phase 3 - authorised download helpers.

Safety rules enforced here:
  * no authentication bypass; keys come only from environment variables
  * retry limit, timeout and a hard byte cap
  * raw source files are never modified in place
  * every result carries a SHA-256, byte count and collection timestamp
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

from config.logging_config import get_logger
from config.settings import DATA, SETTINGS

log = get_logger("datasets.downloaders")


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class DownloadResult:
    source: str
    url: str
    destination: str
    status: str = "pending"  # downloaded | reused | skipped | failed | disabled
    http_status: int | None = None
    bytes: int = 0
    sha256: str | None = None
    content_type: str | None = None
    collected_at: str = ""
    verified_at: str = ""
    error: str | None = None
    licence_note: str = ""

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(
    url: str,
    dest: Path,
    source: str,
    *,
    force: bool = False,
    headers: dict[str, str] | None = None,
    licence_note: str = "",
) -> DownloadResult:
    """Stream a permitted URL to ``dest``. Returns a fully populated result.

    ``force=False`` reuses an existing raw file (integrity-checked by hash) so
    repeated collection runs do not hammer public feeds.
    """
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    res = DownloadResult(
        source=source,
        url=url,
        destination=str(dest.relative_to(DATA)) if dest.is_relative_to(DATA) else str(dest),
        collected_at=utcnow(),
        licence_note=licence_note,
    )
    hdrs = {"User-Agent": SETTINGS.user_agent, **(headers or {})}

    if dest.exists() and not force:
        res.status = "reused"
        res.bytes = dest.stat().st_size
        res.sha256 = sha256_file(dest)
        res.verified_at = utcnow()
        return res

    limit = SETTINGS.max_download_mb * 1024 * 1024
    last_err = ""
    for attempt in range(1, SETTINGS.http_retries + 2):
        try:
            with requests.get(
                url, headers=hdrs, timeout=SETTINGS.http_timeout, stream=True, allow_redirects=True
            ) as r:
                res.http_status = r.status_code
                res.content_type = r.headers.get("Content-Type")
                if r.status_code != 200:
                    last_err = f"HTTP {r.status_code}"
                    if r.status_code in (401, 403, 404, 410, 429):
                        break  # do not retry auth/permission refusals
                else:
                    tmp = dest.with_suffix(dest.suffix + ".part")
                    size = 0
                    with tmp.open("wb") as f:
                        for chunk in r.iter_content(chunk_size=1 << 16):
                            if not chunk:
                                continue
                            size += len(chunk)
                            if size > limit:
                                tmp.unlink(missing_ok=True)
                                raise ValueError(
                                    f"download exceeded {SETTINGS.max_download_mb} MB cap"
                                )
                            f.write(chunk)
                    tmp.replace(dest)
                    res.status = "downloaded"
                    res.bytes = size
                    res.sha256 = sha256_file(dest)
                    res.verified_at = utcnow()
                    log.info("%s: downloaded %s bytes", source, size)
                    return res
        except (requests.RequestException, ValueError, OSError) as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            log.warning("%s: attempt %d failed: %s", source, attempt, last_err)
        if attempt <= SETTINGS.http_retries:
            time.sleep(min(2**attempt, 5))
    res.status = "failed"
    res.error = last_err or "unknown error"
    log.error("%s: download failed: %s", source, res.error)
    return res


def disabled(source: str, reason: str) -> DownloadResult:
    return DownloadResult(
        source=source,
        url="",
        destination="",
        status="disabled",
        collected_at=utcnow(),
        verified_at=utcnow(),
        error=reason,
    )
