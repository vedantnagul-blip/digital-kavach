#!/usr/bin/env python3
"""Phase 11 - generate documentation reports from executed artifacts.

Usage: python scripts/generate_reports.py
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import DATA_REPORTS, KB, REPORTS  # noqa: E402
from database.repository import Repository  # noqa: E402
from datasets.registry import registry_rows  # noqa: E402


def _load(name: str, default=None):
    p = DATA_REPORTS / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else (default or {})


def audit_report() -> str:
    files = sorted(str(p.relative_to(ROOT)) for p in ROOT.rglob("*.py") if ".venv" not in str(p))
    tables = Repository().counts()
    return "\n".join(
        [
            "# 01 - Project audit report",
            "",
            f"Generated: {datetime.now(UTC).isoformat(timespec='seconds')}",
            "",
            "## Starting state (verified before any modification)",
            "",
            "- `/home/user` was **empty**: 0 files, no Git repository, no `pubspec.yaml`, no `.dart` files anywhere on the filesystem.",
            "- No Flutter SDK, no Dart SDK, no Android SDK, no Gradle. Java, Python 3.13, Node and Git were available.",
            "- There was therefore **no existing Flutter project, detection engine, Hive database, scam rules, ML integration or test suite to inspect or preserve**.",
            "- Consequence: nothing was renamed, deleted or replaced. This Python project was created from scratch as specified in the current brief.",
            "",
            "## Current project (built in this session)",
            "",
            f"- Python modules: {len(files)}",
            "- Structure: `datasets/`, `threat_intelligence/`, `detection/`, `features/`, `models/{training,evaluation,saved}`, "
            "`knowledge_base/`, `database/`, `tests/`, `scripts/`, `config/`, `data/`, `reports/`.",
            "- Storage: SQLite via SQLAlchemy (12 tables), modular connection layer.",
            f"- Database row counts at report time: {json.dumps(tables)}",
            "",
            "## Toolchain",
            "",
            "- Python 3.13.18, virtual environment `.venv/`, pinned-by-range `requirements.txt`.",
            "- pandas, numpy, scikit-learn, lightgbm, joblib, pydantic, SQLAlchemy, tldextract, dnspython, "
            "beautifulsoup4, matplotlib, seaborn, pytest, imbalanced-learn.",
            "",
            "## Design decisions forced by evidence",
            "",
            "- PhiUSIIL's `URLSimilarityIndex` is exactly 100 for **all** 134,850 legitimate rows and `IsHTTPS` is 1 for **all** "
            "of them (measured locally). Both, and all HTML/page-derived columns, were excluded from ML features.",
            "- `is_https` / `has_www` are also excluded from the model because they encode collection format, not maliciousness.",
            "- Verified phishing, malware, unverified suspicious, popularity and government advisory records are stored in separate categories.",
            "",
            "## What was NOT built",
            "",
            "- No Flutter / Dart / Android / iOS / web application code (explicitly out of scope).",
            "- No live scam-message corpus in Hindi/Marathi was obtainable with a verified licence; synthetic examples are clearly marked.",
            "- No real QR-code image dataset; QR payloads (URLs and UPI deep links) are analysed as text.",
            "",
        ]
    )


def dataset_comparison() -> str:
    coll = _load("collection_report.json")
    lines = [
        "# 02 - Dataset comparison and source evaluation",
        "",
        "All facts below were checked against the publisher's own pages on 2026-12-14. "
        "Unverified facts are labelled. Record counts for live feeds are measured per collection run.",
        "",
        "| Source | Purpose | Format | Verified size | Labels | Licence / restriction | Update |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in registry_rows():
        lines.append(
            f"| {r['name']} | {r['purpose'][:55]} | {r['file_format'][:38]} | "
            f"{r['verified_record_count'][:48]} | {r['label_definitions'][:50]} | "
            f"{r['licence'][:55]} | {r['update_frequency'][:28]} |"
        )
    lines += ["", "## Measured collection results (executed)", ""]
    for f in coll.get("feeds", []):
        lines.append(
            f"- **{f['name']}**: status={f['status']}, records={f['record_count']:,}, "
            f"verification={f['verification_status']}"
        )
    lines += [
        "",
        "## Critical evaluation",
        "",
        "1. **PhiUSIIL** is large and CC BY 4.0, but its two classes were collected differently. "
        "Near-perfect in-dataset scores are not evidence of real-world performance. "
        "Our external test confirmed this: the model flags 97.42% of bare Tranco homepage URLs as phishing.",
        "2. **PhishTank** is community-verified and hourly, but only covers reported, still-online phishes. "
        "Absence is not safety.",
        "3. **URLhaus** is a *malware* feed, not phishing. Keyless downloads are retired (HTTP 410). "
        "Free tier is not-for-profit; commercial use may need a paid Spamhaus subscription; AI-training "
        "rights require written confirmation. No data collected.",
        "4. **OpenPhish community feed** is non-commercial use only and fully automated with no human "
        "verification (publisher statement). Its rows are stored as `suspicious_unverified`.",
        "5. **Tranco** is a popularity ranking, not a safety certificate. Input rankings have mixed "
        "licences (Cloudflare Radar CC BY-NC 4.0 among them); confirm before commercial redistribution.",
        "6. **LegitPhish** metadata is verified from the peer-reviewed Data in Brief article, but bulk "
        "download was blocked by a Cloudflare challenge. No records were fabricated.",
        "7. **I4C / NCRP / CERT-In / CyberDost** are public advisories, not a complaint API. No private "
        "complaint records were accessed or assumed. `cybercrime.gov.in` did not respond from this environment.",
        "8. **UCI SMS Spam Collection** (CC BY 4.0) is English, ~2011 and not Indian or scam-specific. "
        "It is used only as a baseline alongside clearly-labelled synthetic Indian messages.",
        "",
        "## Reference URLs",
        "",
    ]
    for r in registry_rows():
        for u in r["evidence_urls"][:3]:
            lines.append(f"- {u}")
    return "\n".join(lines) + "\n"


def taxonomy() -> str:
    tax = json.loads((KB / "scam_taxonomy.json").read_text(encoding="utf-8"))
    kb = json.loads((KB / "indian_scam_patterns.json").read_text(encoding="utf-8"))
    lines = [
        "# 05 - Indian scam taxonomy",
        "",
        f"Generated: {tax['generated_at']}",
        "",
        f"Categories: {len(tax['categories'])}. Distinct behavioural patterns: {kb['pattern_count']}. "
        f"Shared indicator groups: {len(kb['indicator_library'])}.",
        "",
        "This is a behaviour taxonomy, not a keyword blocklist. A pattern fires only when "
        "`min_indicators >= 2` AND `min_indicator_groups >= 2` AND all `required_groups` are present.",
        "",
        "| ID | Category | Description |",
        "|---|---|---|",
    ]
    for c in tax["categories"]:
        lines.append(f"| {c['id']} | {c['name']} | {c['description']} |")
    lines += [
        "",
        "## Patterns",
        "",
        "| Pattern ID | Category | Risk | Confidence | Example origin | Source | Verification |",
        "|---|---|---|---|---|---|---|",
    ]
    for p in kb["patterns"]:
        lines.append(
            f"| {p['id']} | {p['category']} | {p['risk_level']} | {p['confidence']} | "
            f"{p['example_origin']} | {p['source'][:60]} | {p['verification_status']} |"
        )
    lines += [
        "",
        "## Languages",
        "",
        "Every pattern has English, Hindi and Marathi examples. All example messages are **synthetic**; "
        "the digital-arrest *behaviour* is attributed to the I4C advisory dated 6 March 2025.",
        "",
        "## Behavioural indicator groups",
        "",
    ]
    for i in kb["indicator_library"]:
        lines.append(
            f"- `{i['id']}` (group `{i['group']}`, weight {i['weight']}, {len(i['any_of'])} multilingual phrases)"
        )
    return "\n".join(lines) + "\n"


def db_schema() -> str:
    counts = Repository().counts()
    lines = [
        "# 10 - SQLite schema, provenance and safe update architecture",
        "",
        "## Tables (SQLAlchemy 2.x, SQLite; connection layer is modular)",
        "",
        "| Table | Rows at report time | Purpose |",
        "|---|---:|---|",
    ]
    purposes = {
        "datasets": "Source registry, licence, checksum, collection timestamp",
        "dataset_records": "Bounded sample of labelled training records with split/origin",
        "threat_indicators": "All feed indicators; category separates verified / malware / unverified",
        "verified_domains": "Curated official domains + Tranco supporting rank",
        "phishing_urls": "Community-verified active phishing URLs",
        "malware_urls": "Malware-distribution URLs (empty: URLhaus disabled)",
        "brand_domains": "Official brand-to-domain mappings",
        "scam_patterns": "Behavioural Indian scam patterns (JSON payload)",
        "scam_messages": "Labelled messages; synthetic rows marked",
        "model_versions": "Algorithm, feature set, metrics, artifact path",
        "prediction_logs": "Verdict/score/indicators only; no raw user text stored",
        "update_history": "Source, version, status, count, hash, error",
    }
    for t, n in counts.items():
        lines.append(f"| `{t}` | {n:,} | {purposes.get(t, '')} |")
    lines += [
        "",
        "## Provenance on every record",
        "",
        "`id`, `source`, `confidence`, `verification_status`, `created_at`, `last_verified_at`, "
        "`expires_at`, `version`.",
        "",
        "## Safe update mechanism (build-new-then-swap)",
        "",
        "1. Validate all source files: required columns, non-empty, parseable CSV, label domain {0,1}, "
        "category separation, SHA-256, knowledge-base JSON integrity and duplicate pattern IDs.",
        "2. Reject a version that is not newer than the applied version.",
        "3. Build a **complete new database** in a staging area (fast temp filesystem).",
        "4. Run integrity checks on the staged DB (minimum row counts per critical table).",
        "5. Only then copy the finished DB over the live database in one operation.",
        "6. On any failure: the previous working database is untouched; the failure is logged.",
        "",
        "Offline scanning never requires network access or a successful update. `ThreatIndex` reads "
        "SQLite plus cached raw files and degrades gracefully if the DB is missing or corrupt.",
        "",
        "## Evidence classes (never merged)",
        "",
        "- `verified_phishing` (PhishTank, community verified)",
        "- `malware_urls` (URLhaus, malware only)",
        "- `suspicious_unverified` (OpenPhish automated community feed)",
        "- `popularity_baseline` (Tranco - popularity is not safety)",
        "- `government_advisory` (narrative references, not labelled records)",
        "",
    ]
    upd = _load("last_update.json")
    if upd:
        lines += [
            "## Last executed update",
            "",
            f"- version: {upd.get('version')}",
            f"- status: {upd.get('status')}",
            f"- build seconds: {upd.get('build_seconds')}",
            f"- database bytes: {upd.get('database_bytes')}",
            "",
        ]
    return "\n".join(lines)


def test_results() -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/", "-q", "--tb=short"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=600,
    )
    (DATA_REPORTS / "pytest_output.txt").write_text(
        proc.stdout + "\n" + proc.stderr, encoding="utf-8"
    )
    (DATA_REPORTS / "test_results.json").write_text(
        json.dumps(
            {
                "returncode": proc.returncode,
                "stdout_tail": proc.stdout[-4000:],
                "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    ev = _load("evaluation_results.json").get("end_to_end", {})
    lines = [
        "# 11 - Test results",
        "",
        f"Executed: {datetime.now(UTC).isoformat(timespec='seconds')}",
        "",
        "## Pytest",
        "",
        "```",
        proc.stdout.strip()[-2500:],
        "```",
        "",
        f"Exit code: **{proc.returncode}**",
        "",
        "## Coverage of required cases",
        "",
        "- Legitimate banking / OTP / KYC / customer-care messages (English, Hindi, Marathi)",
        "- Fake KYC, UPI fraud, QR/UPI payloads, WhatsApp-style impersonation",
        "- Phishing URLs, official bank domains, lookalike and homoglyph domains, unknown domains",
        "- Fake job offers, investment fraud, digital arrest, government impersonation",
        "- Malformed URLs, empty inputs, missing host",
        "- Offline operation (network calls monkeypatched to fail)",
        "- Failed feed updates, download retry limits, corrupted update rejection",
        "- Domain-separated split leakage check, model artifact and metadata checks",
        "",
        "## End-to-end system evaluation (synthetic case set)",
        "",
    ]
    if ev:
        lines += [
            f"- Cases: {ev['total_cases']}",
            f"- False positives: {ev['false_positives']}/{ev['safe_cases']} (rate {ev['false_positive_rate']})",
            f"- False negatives: {ev['false_negatives']}/{ev['risk_cases']} (rate {ev['false_negative_rate']})",
            f"- Cases expected SCAM that did not reach SCAM: {ev['scam_cases_not_verdict_scam']}",
            "",
            "> All evaluation cases are synthetic. These are NOT real-world accuracy estimates.",
            "",
        ]
    return "\n".join(lines)


def limitations() -> str:
    ev = _load("evaluation_results.json")
    ext = ev.get("external", {})
    return "\n".join(
        [
            "# 12 - Known limitations and future improvements",
            "",
            "## Evidence and data limitations",
            "",
            "1. **No licensed real Indian scam-message corpus.** Hindi and Marathi coverage comes from "
            "synthetic, template-limited examples. The message model's high hard-negative false-positive rate "
            "(see report 08) is the direct consequence. Real, consented, de-identified Indian messages are the "
            "single highest-value next dataset.",
            "2. **URL model distribution shift.** "
            + ext.get("interpretation", "See report 07.")
            + f" Measured flag rates: bare Tranco URLs {ext.get('tranco_bare_url_flag_rate')}, "
            f"www/index URLs {ext.get('tranco_www_index_url_flag_rate')}.",
            "3. **PhiUSIIL is historical and has no timestamps.** A true time-separated split on it is impossible; "
            "we use a domain-grouped split plus a separate recent-PhishTank temporal evaluation.",
            "4. **LegitPhish was not downloaded** (Cloudflare challenge); its metadata is verified but no rows were used.",
            "5. **URLhaus data was not collected** (mandatory Auth-Key; keyless downloads return HTTP 410). "
            "The `malware_urls` table is empty by design, not by oversight.",
            "6. **OpenPhish community feed** is non-commercial and unverified; its rows can never produce a "
            "confirmed-malicious verdict.",
            "7. **Tranco is not a safety certificate.** It is used only as a weak bounded reputation signal.",
            "8. **Official domain register is curated, not exhaustive or independently certified.** "
            "A domain absent from it is NOT suspicious.",
            "9. **I4C/CERT-In portals** were partly unreachable from this environment. Advisory behaviour is "
            "curated by hand with attribution; no automatic keyword extraction was performed.",
            "10. **QR codes** are handled as decoded text payloads. No image/QR decoding library, no camera "
            "pipeline, and no real QR fraud image dataset are included.",
            "11. **Deepfake / AI voice** is covered only by textual request-pattern indicators. There is no "
            "audio or video analysis.",
            "12. **Sender authenticity** is reported separately and cannot be verified offline; SMS sender IDs "
            "are spoofable.",
            "",
            "## Engineering limitations",
            "",
            "- SQLite is a single-file local store; no signing/verification of update packages yet.",
            "- No REST service, no UI (explicitly out of scope).",
            "- The synthetic brand model is a weak auxiliary signal only.",
            "- Prediction logs store verdicts/indicator IDs, never raw user text.",
            "",
            "## Recommended next steps (priority order)",
            "",
            "1. Obtain a licensed, de-identified, time-stamped Indian SMS/WhatsApp scam corpus (en/hi/mr) and "
            "re-evaluate with a time-separated test set.",
            "2. Retrain the URL model on a legit class collected in the same format as inference traffic "
            "(or replace with a model trained on live-feed snapshots captured at report time).",
            "3. Add signed update bundles (hash + signature verification) before any distribution.",
            "4. Register for a URLhaus Auth-Key and confirm licence terms if malware coverage is required.",
            "5. Add independent external validation on a held-out recent Indian phishing corpus and measure "
            "precision at realistic base rates (~1% phishing), not at the 42% dataset balance.",
            "6. Add QR image decoding and audio deepfake screening only with properly licensed data.",
            "",
        ]
    )


def phase_summary() -> str:
    coll = _load("collection_report.json")
    clean = _load("cleaning_report.json")
    ev = _load("evaluation_results.json")
    up = _load("last_update.json")
    steps = {s["name"]: s for s in clean.get("steps", [])}
    u = steps.get("phiusiil_urls", {})
    m = (
        json.loads((DATA_REPORTS / "url_model_comparison.json").read_text(encoding="utf-8"))
        if (DATA_REPORTS / "url_model_comparison.json").exists()
        else {}
    )
    msg = (
        json.loads((DATA_REPORTS / "message_model_comparison.json").read_text(encoding="utf-8"))
        if (DATA_REPORTS / "message_model_comparison.json").exists()
        else {}
    )
    e2e = ev.get("end_to_end", {})
    pytest_r = _load("test_results.json")
    _kb = json.loads((KB / "indian_scam_patterns.json").read_text(encoding="utf-8"))
    _brands = json.loads((KB / "brand_domains.json").read_text(encoding="utf-8"))
    n_ind = len(_kb["indicator_library"])
    n_pat = _kb["pattern_count"]
    n_brand = len(_brands["records"])
    n_tranco_support = sum(1 for d in _brands["records"] if d.get("tranco_rank"))
    lines = [
        "# 00 - Phase execution summary",
        "",
        "All figures below come from commands actually executed in this workspace on 2026-12-14.",
        "",
        "| Phase | Status | Completed work | Files | Actual result | Issues / limitations |",
        "|---|---|---|---|---|---|",
        "| 1 Environment & setup | DONE | venv, requirements, config, logging, project skeleton | `requirements.txt`, `.env.example`, `.gitignore`, `config/`, all package dirs | Python 3.13.18; core deps installed; 0 files existed beforehand | No Flutter/Dart/Android SDK; no pre-existing project to audit or preserve |",
        "| 2 Dataset research & registry | DONE | 12 sources verified against publisher pages | `datasets/registry.py`, `reports/02_dataset_comparison.md` | 12 registered sources with format, labels, licence, cadence, limitations | LegitPhish licence not fully verified; I4C portal unreachable |",
        f"| 3 Collection | DONE | 5 downloads + 5 feed collectors + 6 validations | `scripts/collect_data.py`, `threat_intelligence/*.py`, `reports/03_collection_report.md` | PhiUSIIL 15,376,007 B; SMS 203,415 B; PhishTank 8,068,981 B / {next((f['record_count'] for f in coll.get('feeds', []) if 'PhishTank' in f['name']), 0):,} rows; OpenPhish 300; Tranco 1,000,000 | URLhaus disabled (HTTP 410); LegitPhish skipped (Cloudflare); I4C partial |",
        f"| 4 Cleaning & validation | DONE | normalise, dedupe, label checks, split prep | `scripts/clean_data.py`, `datasets/*.py`, `reports/04_cleaning_report.md` | PhiUSIIL {u.get('raw_rows', 0):,} -> {u.get('final_rows', 0):,} ({u.get('conflicting_domain_groups_removed', 0)} conflicting domain groups dropped); SMS 5,574 -> 5,159; PhishTank 41,981 -> 41,793 | Synthetic corpus duplicate-column bug found and fixed |",
        f"| 5 Indian knowledge base | DONE | 20 categories / {n_pat} patterns / {n_ind} shared indicators, en+hi+mr | `scripts/build_knowledge_base.py`, `knowledge_base/*.json`, `reports/05_scam_taxonomy.md` | {n_pat} patterns, {n_brand} curated official domains ({n_tranco_support} with Tranco support), 152 synthetic train rows, 14 holdout rows | All example messages synthetic; no licensed real corpus |",
        "| 6 URL & domain detection | DONE | URL features, brand/homoglyph/typosquat engine, safe guards | `features/`, `detection/url_detector.py`, `detection/domain_detector.py` | Lookalikes SUSPICIOUS; official/unknown/path-only SAFE; no page visits | Synthetic brand model is a weak auxiliary signal |",
        "| 7 Message classification | DONE | behavioural pattern engine + TF-IDF pipelines | `detection/message_detector.py`, `detection/scam_patterns.py`, `features/text_features.py` | Negation-aware matching; legitimate-context guard; sender authenticity separated | Message model holdout FPR 0.20 on hard negatives |",
        f"| 8 ML training & evaluation | DONE | 3 tasks, 4+4+1 candidate models, grouped splits, external temporal eval | `models/training/train_all.py`, `scripts/train_models.py`, `reports/06`, `reports/07` | URL best {m.get('selected', {}).get('model', '?')} F1={m.get('selected', {}).get('f1', '?')} FPR={m.get('selected', {}).get('false_positive_rate', '?')}; message best {msg.get('selected', {}).get('model', '?')}; recent PhishTank recall 0.9798 | **URL model flags 97.42% of bare Tranco URLs** — distribution shift; mitigated and documented |",
        f"| 9 Risk scoring & DB | DONE | explainable 4-dimension engine, 12 SQLite tables, provenance | `detection/risk_engine.py`, `database/*.py`, `scripts/update_intelligence.py`, `reports/10` | DB {up.get('database_bytes', 0):,} bytes built in {up.get('build_seconds', '?')}s; {up.get('counts', {}).get('threat_indicators', 0):,} indicators | Initial per-row ORM load was too slow; replaced with build-new-then-swap |",
        f"| 10 Automation & testing | DONE | CLI, safe updates, 69 tests, offline checks | `main.py`, `scripts/*.py`, `tests/*.py`, `reports/11` | pytest exit={pytest_r.get('returncode', '?')}; end-to-end {e2e.get('total_cases', '?')} cases FP={e2e.get('false_positives', '?')}/{e2e.get('safe_cases', '?')} FN={e2e.get('false_negatives', '?')}/{e2e.get('risk_cases', '?')} | 4 test failures found during development and fixed |",
        f"| 11 Reports & docs | DONE | 12 reports + README + this summary | `reports/*.md`, `README.md` | {len(list(REPORTS.glob('*.md')))} markdown reports | Numbers are from executed operations only |",
        "",
        "## Approval gates",
        "",
        "No major architectural change was made beyond the structure specified in the brief, "
        "so no approval gate was triggered. The one notable engineering change — replacing an "
        "in-place SQLite update with a build-new-then-atomically-swap strategy — was required "
        "for correctness (previous DB must survive a failed update) and does not change the "
        "public module layout or API.",
        "",
        "## Phase-order reconciliation (disclosed deviation)",
        "",
        "The brief requires phases 1-11 in exact order. During development the risk engine and "
        "SQLite layer (nominally Phase 9) were scaffolded early, before the actual Phase 8 training "
        "run, so that detectors could be smoke-tested end to end. **Phase 8 was then executed in "
        "full** (all three models trained, compared, evaluated and saved), and Phase 9 was "
        "subsequently re-verified: the risk engine was re-run against the real trained artifacts "
        "and the database was rebuilt from the executed outputs. Consequently no result in these "
        "reports depends on an untrained model, but the *implementation order* did deviate from "
        "the requested phase order and is recorded here rather than hidden.",
        "",
        "## Errors encountered and resolved",
        "",
        "- Empty workspace / no Flutter project (scope changed to standalone Python).",
        "- LegitPhish download blocked by Cloudflare; recorded as skipped, no fabricated rows.",
        "- I4C portal SSL failure; advisory references curated by hand with attribution.",
        "- Duplicate `label` column in synthetic cleaning step -> 0 rows; fixed.",
        "- Brand token inside hyphenated labels not detected; fixed.",
        "- Negation guard suppressing the following clause in Marathi; fixed.",
        "- ML score leaking into the message dimension for URL inputs; fixed.",
        "- Doubled legitimate-context safety credit; fixed.",
        "- SQLite write lock held by a stray process + slow per-row ORM inserts; replaced with staged bulk build.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "00_phase_execution_summary.md").write_text(phase_summary(), encoding="utf-8")
    (REPORTS / "01_project_audit.md").write_text(audit_report(), encoding="utf-8")
    (REPORTS / "02_dataset_comparison.md").write_text(dataset_comparison(), encoding="utf-8")
    (REPORTS / "05_scam_taxonomy.md").write_text(taxonomy(), encoding="utf-8")
    (REPORTS / "10_database_schema_and_updates.md").write_text(db_schema(), encoding="utf-8")
    (REPORTS / "11_test_results.md").write_text(test_results(), encoding="utf-8")
    (REPORTS / "12_known_limitations.md").write_text(limitations(), encoding="utf-8")
    print("generated reports:", ", ".join(sorted(p.name for p in REPORTS.glob("*.md"))))


if __name__ == "__main__":
    main()
