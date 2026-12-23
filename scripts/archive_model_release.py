#!/usr/bin/env python3
"""Archive the active model artifacts with a SHA-256 manifest before promotion."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
from models.release_manager import archive_current_models
from config.settings import MODELS

ROOT = Path(__file__).resolve().parents[1]

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-id", required=True)
    parser.add_argument("--models-dir", type=Path, default=MODELS)
    parser.add_argument("--releases-dir", type=Path, default=ROOT / "models" / "releases")
    args = parser.parse_args()
    try:
        result = archive_current_models(args.models_dir, args.releases_dir, args.release_id)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
