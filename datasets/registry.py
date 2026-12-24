"""Phase 2 - Dataset & source registry.

Every field below was checked against the publisher's own page during the
2026-12-14 research pass. Where a fact could not be verified, the value is
``"not verified"`` rather than a guess. See reports/02_dataset_comparison.md
for the evidence trail and citation URLs.

This registry is metadata only: it never claims that a dataset was downloaded.
Actual collection results are written by scripts/collect_data.py.
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass(frozen=True)
class SourceSpec:
    name: str
    official_url: str
    category: str                      # training | threat_feed | reputation | government | sms
    purpose: str
    download_url: str
    access_requirement: str
    file_format: str
    verified_record_count: str          # "not verified" when not confirmed by publisher
    label_definitions: str
    licence: str
    usage_restrictions: str
    update_frequency: str
    data_quality_limitations: str
    enabled_by_default: bool = True
    verification_status: str = "verified_metadata"   # verified_metadata | publisher_confirmed | unverified
    evidence_urls: tuple[str, ...] = ()
    notes: str = ""

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["evidence_urls"] = list(d["evidence_urls"])
        return d


SOURCES: dict[str, SourceSpec] = {
    "phiusiil": SourceSpec(
        name="PhiUSIIL Phishing URL (Website)",
        official_url="https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
        category="training",
        purpose="Phishing-URL model training (URL-string features only)",
        download_url="https://archive.ics.uci.edu/static/public/967/phiusiil+phishing+url+dataset.zip",
        access_requirement="None. Public UCI static ZIP.",
        file_format="ZIP containing a single CSV (56 columns, UTF-8 BOM)",
        verified_record_count="235,795 (134,850 legitimate / 100,945 phishing) - UCI catalogue and local file",
        label_definitions="label 1 = legitimate, label 0 = phishing (UCI convention)",
        licence="CC BY 4.0 (UCI dataset page). Attribution required.",
        usage_restrictions="Attribution to Prasad & Chandra (2024) and UCI required on redistribution.",
        update_frequency="Static research dataset (created 2024).",
        data_quality_limitations=(
            "CRITICAL LEAKAGE: locally measured URLSimilarityIndex == 100 for 100% of legitimate rows "
            "and IsHTTPS == 1 for 100% of legitimate rows; 425+ repeated URLs; many page/HTML-derived "
            "features are unavailable at inference. Legitimate class is popular homepages. "
            "No timestamp column -> a time-separated split is not possible on this dataset."),
        evidence_urls=("https://archive-beta.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
                       "https://doi.org/10.1016/j.cose.2023.103545"),
    ),
    "legitphish": SourceSpec(
        name="LegitPhish",
        official_url="https://data.mendeley.com/datasets/hx4m73v2sf/2",
        category="training",
        purpose="Independent, manually verified phishing/legitimate URL benchmark",
        download_url="https://data.mendeley.com/datasets/hx4m73v2sf/2",
        access_requirement="Manual download from Mendeley Data. Automated file endpoint returned Cloudflare 403 in this environment.",
        file_format="CSV (raw URL + 17 structural/lexical features + ClassLabel)",
        verified_record_count="101,219 (63,678 phishing / 37,540 legitimate; 1 row unlabelled) - publisher description",
        label_definitions="ClassLabel 0 = phishing, 1 = legitimate",
        licence="Open access under a Creative Commons licence (Data in Brief, open access); exact licence not verified from the Mendeley file page",
        usage_restrictions="Not verified. Confirm the dataset-level licence before redistribution.",
        update_frequency="Static; version 2 (v1 published 2025-04-07).",
        data_quality_limitations="Mostly Latin-script/English URLs; binary labels with no ambiguous class; legitimate URLs drawn from Wikipedia/Stack Overflow-style sources.",
        verification_status="verified_metadata",
        enabled_by_default=False,
        evidence_urls=("https://pmc.ncbi.nlm.nih.gov/articles/PMC12538017/",
                       "https://doi.org/10.1016/j.dib.2025.111972"),
        notes="Metadata verified from the peer-reviewed data article. Bulk download NOT performed.",
    ),
    "sms_spam_collection": SourceSpec(
        name="UCI SMS Spam Collection",
        official_url="https://archive.ics.uci.edu/dataset/228/sms+spam+collection",
        category="sms",
        purpose="English spam/ham baseline for message classification",
        download_url="https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        access_requirement="None. Public UCI static ZIP.",
        file_format="ZIP containing tab-separated SMSSpamCollection (label TAB text) + readme",
        verified_record_count="5,574 (4,827 ham / 747 spam) - UCI catalogue and local file",
        label_definitions="ham = legitimate, spam = unsolicited/spam SMS",
        licence="CC BY 4.0 (UCI dataset page).",
        usage_restrictions="Attribution to Almeida & Hidalgo (2011), DOI 10.24432/C5CC84.",
        update_frequency="Static (donated 2012).",
        data_quality_limitations="Collected ~2011, mostly English, ~403 duplicate rows, not Indian, not scam-specific. Must not be used to estimate real-world accuracy on modern Indian scams.",
        evidence_urls=("https://archive.ics.uci.edu/dataset/228/sms+spam+collection",),
    ),
    "phishtank": SourceSpec(
        name="PhishTank online-valid database",
        official_url="https://www.phishtank.com/developer_info.php",
        category="threat_feed",
        purpose="Community-verified, currently online phishing URLs",
        download_url="https://data.phishtank.com/data/online-valid.csv",
        access_requirement="No key needed for a few downloads/day; optional free application key for higher limits; descriptive User-Agent required.",
        file_format="CSV: phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target",
        verified_record_count="not verified (feed size changes hourly; measured per collection run)",
        label_definitions="verified=yes AND online=yes for every row in this feed; target = impersonated brand when known",
        licence="PhishTank terms point to the Cisco EULA; FAQ permits commercial use of the data without charge, with no warranty of accuracy. The terms page itself is CC BY-SA 2.5 - that licence covers the terms document, not the feed.",
        usage_restrictions="Rate limits (HTTP 509 when exceeded); automation restrictions in archived OpenDNS terms; verify current terms before commercial redistribution.",
        update_frequency="Hourly, on the hour (publisher).",
        data_quality_limitations="Only URLs already reported and verified by the community. New phishing pages are absent. 'online' describes the feed snapshot, not a guarantee. No claim that unlisted URLs are safe.",
        evidence_urls=("https://www.phishtank.com/developer_info.php", "https://phishtank.com/api_info.php"),
    ),
    "urlhaus": SourceSpec(
        name="URLhaus (abuse.ch / Spamhaus)",
        official_url="https://urlhaus.abuse.ch/api/",
        category="threat_feed",
        purpose="Malware-distribution URLs (NOT phishing URLs)",
        download_url="https://urlhaus-api.abuse.ch/v2/files/exports/{AUTH_KEY}/recent.csv",
        access_requirement="Mandatory free Auth-Key from https://auth.abuse.ch/ ; keyless /downloads/ path retired (verified HTTP 410 on 2026-12-14).",
        file_format="CSV / JSON database dumps; also RPZ, hostfile, plain-text URL list",
        verified_record_count="not verified (no key held; no data collected)",
        label_definitions="Malware-distribution URLs with online/offline status, tags, payload hashes. Not a phishing label.",
        licence="abuse.ch Terms of Use (updated 2025-11-04 / 2026-10-21); NOT CC0.",
        usage_restrictions="Free tier is for not-for-profit use within fair-use limits; commercial/for-profit use may require a paid Spamhaus subscription. Third-party summaries of the terms also state AI/ML training needs prior written consent - confirm directly with abuse.ch before any training use.",
        update_frequency="Dumps regenerated every 5 minutes; publisher asks clients not to fetch more often.",
        data_quality_limitations="Compromised legitimate sites and shared hosting appear in the feed; hostname-level blocking causes false positives. Payload list is enrichment, not a blocklist.",
        enabled_by_default=False,
        verification_status="verified_metadata",
        evidence_urls=("https://urlhaus.abuse.ch/api/", "https://urlhaus.abuse.ch/about/"),
        notes="Feed ships DISABLED. Enable only with URLHAUS_AUTH_KEY and a confirmed licence for your use case.",
    ),
    "openphish": SourceSpec(
        name="OpenPhish Community Feed",
        official_url="https://openphish.com/phishing_feeds.html",
        category="threat_feed",
        purpose="Current phishing URLs (community tier)",
        download_url="https://openphish.com/feed.txt",
        access_requirement="Public text feed, but the community tier is licensed for NON-COMMERCIAL use only. Opt-in via OPENPHISH_ALLOW_NONCOMMERCIAL_USE=1.",
        file_format="Plain text, one URL per line",
        verified_record_count="not verified (varies; measured per collection run)",
        label_definitions="URLs published as active phishing by an automated system; no per-URL verification/confidence field in the community feed.",
        licence="OpenPhish Terms of Use - https://openphish.com/terms.html",
        usage_restrictions="NON-COMMERCIAL USE ONLY for the community feed. Premium/Platinum tiers are paid subscriptions.",
        update_frequency="Every 12 hours for the community feed (publisher's comparison table and GitHub README).",
        data_quality_limitations="Fully automated with no human validation (publisher statement); small feed window; no brand/verification metadata in the free tier.",
        enabled_by_default=False,
        evidence_urls=("https://openphish.com/phishing_feeds.html",
                       "https://github.com/openphish/public_feed"),
        notes="One research fetch was performed on 2026-12-14 for non-commercial evaluation only. Disabled by default.",
    ),
    "tranco": SourceSpec(
        name="Tranco top-1M ranking",
        official_url="https://tranco-list.eu/",
        category="reputation",
        purpose="Popularity baseline / false-positive reduction (NOT a safety certificate)",
        download_url="https://tranco-list.eu/top-1m.csv.zip",
        access_requirement="None for the daily list; API key only for custom lists.",
        file_format="ZIP containing headerless CSV: rank,domain",
        verified_record_count="1,000,000 (local file, list generated 2026-12-13)",
        label_definitions="No safety label. Rank = aggregated popularity position.",
        licence="No licence stated for the combined list on the pages read. Input rankings have mixed licences, incl. Cloudflare Radar CC BY-NC 4.0 and CrUX CC BY-SA 4.0 / CC BY 4.0. Confirm before commercial redistribution.",
        usage_restrictions="Cite the NDSS 2019 paper and the permanent list ID. Popularity is not proof of safety.",
        update_frequency="Daily by 00:00 UTC, 30-day rolling aggregation.",
        data_quality_limitations="Global aggregate; under-represents India-specific traffic; 24-48h lag; bot traffic; can be manipulated. Malicious domains have appeared in popularity rankings.",
        evidence_urls=("https://tranco-list.eu/", "https://doi.org/10.14722/ndss.2019.23386"),
    ),
    "i4c_advisories": SourceSpec(
        name="I4C / NCRP public advisories and Daily Digest",
        official_url="https://cybercrime.gov.in/Webform/Advisory.aspx",
        category="government",
        purpose="Indian fraud techniques, impersonation methods and warning signs",
        download_url="https://cybercrime.gov.in/Webform/Advisory.aspx",
        access_requirement="Public HTML/PDF publications. No public real-time complaint API; no access to private NCRP records.",
        file_format="HTML index + linked PDF advisories / infographics",
        verified_record_count="not verified (portal did not respond from this environment on 2026-12-14)",
        label_definitions="Not a labelled dataset. Advisory text describing modus operandi.",
        licence="Government publication; reuse terms not verified. Treat as attribution-required reference material, not redistributable data.",
        usage_restrictions="Do not treat reported suspect identifiers or user reports as independently verified scams.",
        update_frequency="Not published as a machine-readable schedule; check daily.",
        data_quality_limitations="Narrative advisories, not structured records. Cannot be converted automatically into thousands of keyword rules.",
        enabled_by_default=False,
        verification_status="unverified",
        evidence_urls=("https://cybercrime.gov.in/Webform/Advisory.aspx",
                       "https://cybercrime.gov.in/Webform/daily-digest.aspx",
                       "https://cybercrime.gov.in/pdf/Advisories/ADVISORYTAU-ADV-003DigitalArrest06.03.2025.pdf"),
        notes="Verified example: I4C advisory dated 6 March 2025 describes a four-stage digital-arrest pattern (impersonation, intimidation, digital confinement, monetary extortion).",
    ),
    "cert_in": SourceSpec(
        name="CERT-In advisories",
        official_url="https://www.cert-in.org.in/",
        category="government",
        purpose="Official Indian technical security advisories",
        download_url="https://www.cert-in.org.in/s2cMainServlet?pageid=PUBVLNOTES02",
        access_requirement="Public HTML pages (JS-driven listing).",
        file_format="HTML / linked PDF",
        verified_record_count="not verified (page did not return a parseable listing from this environment)",
        label_definitions="Not a labelled dataset.",
        licence="Government publication; reuse terms not verified.",
        usage_restrictions="Attribution required; no automated bulk scraping.",
        update_frequency="Not published as a machine-readable schedule.",
        data_quality_limitations="Technical vulnerability advisories, not scam-message corpora.",
        enabled_by_default=False,
        verification_status="unverified",
        evidence_urls=("https://www.cert-in.org.in/",),
    ),
    "cyberdost": SourceSpec(
        name="CyberDost (I4C awareness channel)",
        official_url="https://x.com/CyberDost",
        category="government",
        purpose="Public cyber-safety awareness material and scam examples",
        download_url="https://x.com/CyberDost",
        access_requirement="Public social-media account; API access typically requires platform credentials.",
        file_format="Social posts / infographics",
        verified_record_count="not verified",
        label_definitions="Not a labelled dataset.",
        licence="Platform terms apply; reuse rights not verified.",
        usage_restrictions="Do not scrape in violation of platform terms.",
        update_frequency="Irregular.",
        data_quality_limitations="Awareness material, not verified incident records.",
        enabled_by_default=False,
        verification_status="unverified",
        evidence_urls=("https://x.com/CyberDost",),
    ),
    "scamshield_public_indian_messages": SourceSpec(
        name="ScamShield public Indian SMS corpus (real-origin rows only)",
        official_url="https://github.com/jeyadev-jd/ScamShield",
        category="sms",
        purpose="Auxiliary robustness/development data for Indian SMS wording; never the independent accuracy holdout",
        download_url="https://github.com/jeyadev-jd/ScamShield",
        access_requirement="Manual review and download of the source files described in the publisher repository; do not scrape or silently fetch during normal training.",
        file_format="Publisher-described CSV corpus; normalize into the documented Digital Kavach adapter schema before use.",
        verified_record_count="6,985 real-origin rows claimed by publisher README; not independently re-counted by Digital Kavach",
        label_definitions="Publisher describes source labels as spam/ham; promotional-spam versus smishing split uses keyword rules and spot-checking, not full independent hand labelling.",
        licence="MIT as declared by the publisher for its ScamShield dataset rows; retain attribution and re-check source-file notices before redistribution.",
        usage_restrictions="Auxiliary training/development or robustness analysis only. Exclude from independent test metrics and real-world accuracy claims. Preserve original label and label_method; never silently promote spam to confirmed fraud.",
        update_frequency="Static repository snapshot; record exact commit SHA and source-file SHA-256 when imported.",
        data_quality_limitations="Publisher reports 6,985 real-origin rows, but source collection is partly documented; promotional spam dominates; scam/smishing labels are partly keyword-derived and spot-checked; English and romanised text only. Not a representative human-labelled multilingual Indian scam benchmark.",
        enabled_by_default=False,
        verification_status="partially_verified_auxiliary",
        evidence_urls=("https://github.com/jeyadev-jd/ScamShield",
                       "https://github.com/jeyadev-jd/ScamShield/blob/main/data/raw/README.md"),
        notes="Approved as auxiliary-only candidate. No dataset bytes have been imported into Digital Kavach; source count and schema must be re-verified at import time.",
    ),
    "curated_indian_scam_kb": SourceSpec(
        name="Digital Kavach curated Indian scam knowledge base",
        official_url="local://knowledge_base/indian_scam_patterns.json",
        category="government",
        purpose="Behavioural Indian scam patterns in English, Hindi and Marathi",
        download_url="local://knowledge_base/indian_scam_patterns.json",
        access_requirement="Bundled with the project. No network access.",
        file_format="JSON",
        verified_record_count="measured at runtime (see reports/05_scam_taxonomy.md)",
        label_definitions="Each pattern carries example_origin = verified_advisory | synthetic | curated_real_world_report and verification_status.",
        licence="Project-authored content; advisory-derived behaviour is attributed to I4C/CERT-In.",
        usage_restrictions="Synthetic examples must never be presented as real incident records.",
        update_frequency="Manual curation.",
        data_quality_limitations="Synthetic examples are not evidence of real-world prevalence or accuracy.",
        evidence_urls=(),
    ),
    "curated_indian_messages": SourceSpec(
        name="Digital Kavach synthetic Indian message corpus",
        official_url="local://data/synthetic/indian_scam_messages.csv",
        category="sms",
        purpose="Multilingual (en/hi/mr) training + hard-negative evaluation where no licensed real corpus is available",
        download_url="local://data/synthetic/indian_scam_messages.csv",
        access_requirement="Bundled/generated locally.",
        file_format="CSV: text,label,language,category,origin",
        verified_record_count="measured at runtime",
        label_definitions="scam / safe. origin = synthetic for every row.",
        licence="Project-authored synthetic content.",
        usage_restrictions="NOT for estimating deployed accuracy. Synthetic data only.",
        update_frequency="Manual curation.",
        data_quality_limitations="Template diversity is limited; will not represent real Indian scam traffic; models trained on it can overfit phrasing.",
        evidence_urls=(),
    ),
}


def get_source(name: str) -> SourceSpec:
    if name not in SOURCES:
        raise KeyError(f"Unknown source {name!r}. Available: {sorted(SOURCES)}")
    return SOURCES[name]


def registry_rows() -> list[dict[str, Any]]:
    rows = []
    for key, spec in SOURCES.items():
        row = spec.as_dict()
        row["source_key"] = key
        rows.append(row)
    return rows


def sources_by_category(category: str) -> list[SourceSpec]:
    return [v for v in SOURCES.values() if v.category == category]
