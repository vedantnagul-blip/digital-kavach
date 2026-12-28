"""Offline secret and repository hygiene scanner for Digital Kavach.

Scans tracked/workspace text files for common credential patterns, private key
headers, and oversized binaries. Never prints matched secret values.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    ".venv",
    "venv",
}

TEXT_EXTENSIONS = {
    ".py",
    ".md",
    ".txt",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".cfg",
    ".ini",
    ".env",
    ".example",
    ".sh",
    ".ps1",
}

SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_header", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("openai_like_key", re.compile(r"\bsk-[A-Za-z0-9]{32,}\b")),
    (
        "hardcoded_secret_assignment",
        re.compile(
            r"(?i)\b(?:api_key|secret_key|password|access_token)\s*=\s*[\"'][A-Za-z0-9_\-/+=]{16,}[\"']"
        ),
    ),
]

DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB


def iter_files(root: Path) -> list[Path]:
    results: list[Path] = []
    for path in root.rglob("*"):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file():
            results.append(path)
    return sorted(results)


def scan_directory(
    root: Path,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> list[dict[str, object]]:
    findings: list[dict[str, object]] = []
    for path in iter_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            size = path.stat().st_size
        except OSError:
            continue

        if size > max_file_bytes:
            findings.append(
                {
                    "path": rel,
                    "line": 0,
                    "rule": "oversized_file",
                    "detail": f"{size} bytes exceeds limit {max_file_bytes}",
                }
            )
            continue

        if path.suffix.lower() not in TEXT_EXTENSIONS:
            continue

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for line_no, line in enumerate(content.splitlines(), start=1):
            for rule_name, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        {
                            "path": rel,
                            "line": line_no,
                            "rule": rule_name,
                            "detail": "Potential secret pattern detected (value redacted)",
                        }
                    )
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan repository for secrets and hygiene issues.")
    parser.add_argument("--root", type=Path, default=Path("."), help="Directory to scan")
    parser.add_argument(
        "--max-file-bytes",
        type=int,
        default=DEFAULT_MAX_FILE_BYTES,
        help="Maximum allowed file size in bytes",
    )
    args = parser.parse_args(argv)

    findings = scan_directory(args.root.resolve(), max_file_bytes=args.max_file_bytes)
    if findings:
        print(f"Found {len(findings)} hygiene/secret issue(s):")
        for item in findings:
            print(f"- {item['path']}:{item['line']} [{item['rule']}] {item['detail']}")
        return 1

    print("Secret and hygiene scan passed: 0 findings.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
