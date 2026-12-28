"""Central configuration. All values come from the environment; no secrets in code."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
KB = ROOT / "knowledge_base"
MODELS = ROOT / "models" / "saved"
REPORTS = ROOT / "reports"
DATA_REPORTS = DATA / "reports"


def load_env(path: Path | None = None) -> None:
    """Minimal .env loader. Never logs values. Does not override real env vars."""
    p = path or ROOT / ".env"
    if not p.exists():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


load_env()


@dataclass(frozen=True)
class Settings:
    db_path: Path = field(
        default_factory=lambda: Path(
            os.environ.get("DK_DB_PATH", "data/processed/digital_kavach.db")
        )
    )
    http_timeout: int = int(os.environ.get("DK_HTTP_TIMEOUT", "30"))
    http_retries: int = int(os.environ.get("DK_HTTP_RETRIES", "2"))
    max_download_mb: int = int(os.environ.get("DK_MAX_DOWNLOAD_MB", "200"))
    log_level: str = os.environ.get("DK_LOG_LEVEL", "INFO")
    user_agent: str = "DigitalKavach-Research/0.1 (offline scam-detection research)"
    phishtank_app_key: str = os.environ.get("PHISHTANK_APP_KEY", "")
    urlhaus_auth_key: str = os.environ.get("URLHAUS_AUTH_KEY", "")
    openphish_allowed: bool = os.environ.get("OPENPHISH_ALLOW_NONCOMMERCIAL_USE", "0") == "1"

    def resolved_db_path(self) -> Path:
        p = self.db_path if self.db_path.is_absolute() else ROOT / self.db_path
        p.parent.mkdir(parents=True, exist_ok=True)
        return p


SETTINGS = Settings()
for _d in (
    DATA / "raw",
    DATA / "processed",
    DATA / "external",
    DATA / "synthetic",
    DATA_REPORTS,
    MODELS,
    REPORTS,
):
    _d.mkdir(parents=True, exist_ok=True)
