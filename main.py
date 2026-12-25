#!/usr/bin/env python3
"""Digital Kavach - offline-first Indian scam detection CLI.

Examples:
  python main.py scan --type message --value "Your OTP is 771204. Never share this code."
  python main.py scan --type url --value "https://sb1.example/verify"
  python main.py scan --type qr --value "upi://pay?pa=shop@ybl&am=500"
  python main.py batch --input data/synthetic/indian_holdout_eval.csv --column text
  python main.py status
"""
from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def _engine(log_predictions: bool = True):
    from detection.risk_engine import RiskEngine
    return RiskEngine(log_predictions=log_predictions)


def cmd_scan(args: argparse.Namespace) -> int:
    e = _engine(log_predictions=not args.no_log)
    r = e.scan(args.value, args.type, sender=args.sender)
    print(json.dumps(r.as_dict(), ensure_ascii=False, indent=2))
    return 0


def cmd_batch(args: argparse.Namespace) -> int:
    import csv
    p = Path(args.input)
    if not p.exists():
        print(json.dumps({"error": f"input file not found: {p}"}), file=sys.stderr)
        return 2
    e = _engine(log_predictions=False)
    out = []
    with p.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            value = row.get(args.column, "")
            r = e.scan(value, args.type)
            out.append({"input": value[:120], "verdict": r.verdict, "score": r.risk_score,
                        "confidence": r.confidence, "indicators": [i["id"] for i in r.matched_indicators]})
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from database.repository import Repository, ThreatIndex
    from models.prediction import available_models
    from config.settings import MODELS
    idx = ThreatIndex.load()
    info = {
        "database_tables": Repository().counts(),
        "models": {m: (MODELS / f"{m}.metadata.json").exists() for m in available_models()},
        "offline_index": {
            "verified_phishing_urls": len(idx.phishing_urls),
            "malware_urls": len(idx.malware_urls),
            "suspicious_unverified_urls": len(idx.suspicious_urls),
            "tranco_domains": len(idx.tranco_ranks),
            "official_domains": len(idx.official_domains),
        },
        "network_required_for_scanning": False,
    }
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def _run_script(module: str, extra: list[str]) -> int:
    import runpy
    sys.argv = [module] + extra
    try:
        runpy.run_path(str(ROOT / "scripts" / f"{module}.py"), run_name="__main__")
        return 0
    except SystemExit as exc:
        return int(exc.code or 0)


def _configure_stdio_utf8() -> None:
    """Make JSON/Hindi/Marathi CLI output deterministic on Windows and Unix."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8", errors="backslashreplace")


def main() -> int:
    _configure_stdio_utf8()
    ap = argparse.ArgumentParser(description="Digital Kavach offline scam detection")
    sub = ap.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan a URL, message or QR payload")
    s.add_argument("--value", required=True)
    s.add_argument("--type", default="auto", choices=["auto", "url", "message", "qr"])
    s.add_argument("--sender", default=None)
    s.add_argument("--no-log", action="store_true", help="do not write a prediction log row")
    s.set_defaults(func=cmd_scan)

    b = sub.add_parser("batch", help="scan a CSV column")
    b.add_argument("--input", required=True)
    b.add_argument("--column", default="text")
    b.add_argument("--type", default="message", choices=["auto", "url", "message", "qr"])
    b.set_defaults(func=cmd_batch)

    st = sub.add_parser("status", help="show offline database and model status")
    st.set_defaults(func=cmd_status)

    for name, script in [("collect", "collect_data"), ("clean", "clean_data"),
                         ("train", "train_models"), ("evaluate", "evaluate_models"),
                         ("update", "update_intelligence"), ("report", "generate_reports")]:
        p = sub.add_parser(name, help=f"run scripts/{script}.py")
        p.add_argument("extra", nargs="*", help="arguments passed to the script")
        if name == "train":
            p.add_argument("--task", choices=["all", "url", "message", "brand", "category"], default=None)
            p.set_defaults(func=lambda a, s=script: _run_script(
                s, (["--task", a.task] if a.task else []) + a.extra))
        else:
            p.set_defaults(func=lambda a, s=script: _run_script(s, a.extra))
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
