"""Indian government advisory research (I4C / NCRP / CERT-In / CyberDost).

This is NOT a complaint database and NOT a real-time API. It fetches public
advisory pages when reachable and returns a curated, attributed index of
publication metadata. Advisory *behaviour* is curated by hand into the scam
knowledge base; nothing here converts narrative text into automatic keywords.

No private NCRP complaint records are accessed or assumed to exist.
"""

from __future__ import annotations

from pathlib import Path

import requests
from bs4 import BeautifulSoup

from config.logging_config import get_logger
from config.settings import DATA, SETTINGS
from datasets.downloaders import utcnow
from datasets.registry import get_source
from threat_intelligence import FeedResult

log = get_logger("ti.i4c")

# Publication metadata only, from publicly cited official references.
# These are references for human review, not scraped incident records.
CURATED_ADVISORY_REFERENCES = [
    {
        "id": "i4c-2025-03-06-digital-arrest",
        "title": "I4C advisory on 'Digital Arrest' (dated 6 March 2025)",
        "publisher": "Indian Cyber Crime Coordination Centre (I4C), Ministry of Home Affairs",
        "official_url": "https://cybercrime.gov.in/pdf/Advisories/ADVISORYTAU-ADV-003DigitalArrest06.03.2025.pdf",
        "behaviour": "Four-stage pattern: impersonation of police/CBI/RBI/ED etc., intimidation with fabricated legal allegations, prolonged video-call 'digital confinement', then monetary extortion.",
        "warning_signs": "Video-call 'arrest', demand for immediate transfer to 'clear your name', instructions to stay on camera, claimed secrecy.",
        "category": "digital_arrest",
        "verification_status": "published_advisory_reference",
        "evidence": "https://neetiniyaman.com/digital-arrest-scam-in-india/ (legal commentary citing the advisory); I4C advisory PDF URL",
    },
    {
        "id": "i4c-1930-reporting",
        "title": "National cybercrime helpline 1930 and NCRP reporting guidance",
        "publisher": "I4C / NCRP",
        "official_url": "https://cybercrime.gov.in/",
        "behaviour": "Golden-hour reporting improves the chance of freezing fraudulent transfers; official channel is 1930 / cybercrime.gov.in.",
        "warning_signs": "Any request to avoid official reporting channels.",
        "category": "reporting_guidance",
        "verification_status": "published_official_guidance",
        "evidence": "https://cybercrime.gov.in/",
    },
    {
        "id": "cert-in-advisory-portal",
        "title": "CERT-In published advisories portal",
        "publisher": "Indian Computer Emergency Response Team (CERT-In)",
        "official_url": "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02",
        "behaviour": "Technical vulnerability advisories; not a labelled scam-message corpus.",
        "warning_signs": "",
        "category": "technical_advisory",
        "verification_status": "published_official_portal",
        "evidence": "https://www.cert-in.org.in/",
    },
    {
        "id": "cyberdost-awareness",
        "title": "CyberDost public awareness channel",
        "publisher": "I4C",
        "official_url": "https://x.com/CyberDost",
        "behaviour": "Awareness infographics on current Indian fraud types.",
        "warning_signs": "",
        "category": "awareness",
        "verification_status": "published_official_channel",
        "evidence": "https://x.com/CyberDost",
    },
]


def _fetch_page(url: str, dest: Path) -> tuple[str, str]:
    """Return (status, error). Never raises for network failures."""
    try:
        r = requests.get(
            url, headers={"User-Agent": SETTINGS.user_agent}, timeout=SETTINGS.http_timeout
        )
        if r.status_code != 200:
            return f"http_{r.status_code}", f"HTTP {r.status_code}"
        dest.write_bytes(r.content)
        soup = BeautifulSoup(r.text, "html.parser")
        links = [a.get("href", "") for a in soup.find_all("a", href=True)]
        return "ok", f"parsed {len(links)} links, {len(r.content)} bytes"
    except requests.RequestException as exc:
        return "unreachable", f"{type(exc).__name__}: {exc}"


def collect(*, force: bool = False) -> FeedResult:
    spec = get_source("i4c_advisories")
    out = FeedResult(
        name="I4C / CERT-In / CyberDost public advisory research",
        category="government_advisory",
        source_url=spec.official_url,
        verification_status="mixed",
        confidence=0.7,
        notes="Narrative advisories and curated references only. No private complaint records. No automatic keyword extraction.",
    )
    targets = [
        (
            "i4c_advisories",
            "https://cybercrime.gov.in/Webform/Advisory.aspx",
            "i4c_advisories.html",
        ),
        (
            "i4c_daily_digest",
            "https://cybercrime.gov.in/Webform/daily-digest.aspx",
            "i4c_daily_digest.html",
        ),
        (
            "cert_in",
            "https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02",
            "certin_advisories.html",
        ),
    ]
    fetch_log = []
    for key, url, fname in targets:
        dest = DATA / "raw" / fname
        status, detail = _fetch_page(url, dest)
        fetch_log.append(
            {
                "source": key,
                "url": url,
                "status": status,
                "detail": detail,
                "checked_at": utcnow(),
                "bytes": dest.stat().st_size if dest.exists() else 0,
            }
        )
        if status != "ok":
            out.errors.append(f"{key}: {detail}")
    out.download = {"fetches": fetch_log}
    for ref in CURATED_ADVISORY_REFERENCES:
        out.records.append(
            {
                **ref,
                "source": ref["publisher"],
                "category": "government_advisory",
                "confidence": 0.7,
                "collected_at": out.collected_at,
                "expires_at": "",
                "version": "1",
            }
        )
    out.status = "partial" if out.errors else "ok"
    return out.finish()
