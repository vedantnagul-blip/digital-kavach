#!/usr/bin/env python3
"""Smoke-import core runtime packages in a clean CI environment.

This intentionally imports production libraries without invoking CLI entrypoints,
network collection, training, database migrations, or model deserialization.
"""

from __future__ import annotations

import importlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MODULES = (
    "config.settings",
    "config.logging_config",
    "database.models",
    "database.repository",
    "datasets.registry",
    "datasets.validators",
    "datasets.preprocessing",
    "detection",
    "detection.evidence_aggregator",
    "detection.message_detector",
    "detection.url_detector",
    "detection.risk_engine",
    "features.domain_features",
    "features.text_features",
    "features.url_features",
    "models.prediction",
)


def main() -> int:
    failures: list[dict[str, str]] = []
    imported: list[str] = []
    for name in MODULES:
        try:
            importlib.import_module(name)
            imported.append(name)
        except Exception as exc:  # report the exact failing import, then continue
            failures.append({"module": name, "error_type": type(exc).__name__, "error": str(exc)})
    report = {
        "schema_version": 1,
        "check": "clean_environment_core_runtime_import_smoke",
        "python": sys.version,
        "modules_attempted": len(MODULES),
        "modules_imported": imported,
        "failures": failures,
        "limitations": [
            "This checks import-time compatibility for the listed core modules only.",
            "It does not prove every conditional, optional, plugin, CLI or platform-specific path.",
            "It does not instantiate models, connect to databases, or perform network access.",
        ],
    }
    print(json.dumps(report, indent=2))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
