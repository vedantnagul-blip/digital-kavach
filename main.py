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
            out.append(
                {
                    "input": value[:120],
                    "verdict": r.verdict,
                    "score": r.risk_score,
                    "confidence": r.confidence,
                    "indicators": [i["id"] for i in r.matched_indicators],
                }
            )
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    from config.settings import MODELS
    from database.repository import Repository, ThreatIndex
    from models.prediction import available_models, load_metadata, load_model

    # A fresh checkout may contain an empty SQLite file but no schema. Make
    # status self-initializing and safe to run before any collection/update.
    Repository().init()
    idx = ThreatIndex.load()
    model_names = ("url_model", "message_model", "brand_model", "category_model")
    runtime_models = {}
    for model_name in model_names:
        metadata = load_metadata(model_name)
        artifact_loaded = load_model(model_name) is not None
        if model_name == "url_model":
            from features.url_features import ML_FEATURES

            schema_ok = list(metadata.get("feature_set", [])) == list(ML_FEATURES)
        elif model_name == "message_model":
            schema_ok = metadata.get("feature_schema_version") == "message-kb-taxonomy-v1"
        elif model_name == "brand_model":
            schema_ok = (
                metadata.get("training_policy_version") == "curated-official-domain-negatives-v1"
            )
        else:
            schema_ok = metadata.get("feature_schema_version") == "category-kb-taxonomy-v1"
        runtime_models[model_name] = {
            "artifact_exists": (MODELS / f"{model_name}.joblib").is_file(),
            "metadata_exists": (MODELS / f"{model_name}.metadata.json").is_file(),
            "integrity_loadable": artifact_loaded,
            "schema_compatible": schema_ok,
            "runtime_ready": bool(artifact_loaded and schema_ok),
            "version": metadata.get("version", "none"),
        }
    info = {
        "database_tables": Repository().counts(),
        "models": {m: (MODELS / f"{m}.metadata.json").exists() for m in available_models()},
        "model_runtime": runtime_models,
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

    for name, script in [
        ("collect", "collect_data"),
        ("clean", "clean_data"),
        ("train", "train_models"),
        ("evaluate", "evaluate_models"),
        ("update", "update_intelligence"),
        ("report", "generate_reports"),
    ]:
        p = sub.add_parser(name, help=f"run scripts/{script}.py")
        p.add_argument("extra", nargs="*", help="arguments passed to the script")
        if name == "train":
            p.add_argument(
                "--task", choices=["all", "url", "message", "brand", "category"], default=None
            )
            p.set_defaults(
                func=lambda a, s=script: _run_script(
                    s, (["--task", a.task] if a.task else []) + a.extra
                )
            )
        else:
            p.set_defaults(func=lambda a, s=script: _run_script(s, a.extra))
    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
