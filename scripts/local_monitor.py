#!/usr/bin/env python3
"""Local privacy-safe dashboard and email alerts for Digital Kavach.

Binds to loopback by default. It reads aggregate SQLite metadata only and never
reads prediction text, URLs, senders, or evidence payloads.
"""

from __future__ import annotations

import argparse
import json
import os
import smtplib
import sqlite3
import sys
import threading
import time
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from config.settings import MODELS, SETTINGS  # noqa: E402
from scripts.healthcheck import run_healthcheck  # noqa: E402


def collect_aggregates(db_path: Path) -> dict:
    """Read aggregate counts only; never select prediction content/evidence."""
    result = {
        "prediction_count": 0,
        "verdict_counts": {},
        "input_type_counts": {},
        "model_version_count": 0,
    }
    if not db_path.is_file():
        return result
    uri = "file:" + quote(str(db_path.resolve()).replace("\\", "/"), safe="/:") + "?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=3) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "prediction_logs" in tables:
            result["prediction_count"] = int(
                db.execute("SELECT COUNT(*) FROM prediction_logs").fetchone()[0]
            )
            result["verdict_counts"] = dict(
                db.execute(
                    "SELECT verdict, COUNT(*) FROM prediction_logs GROUP BY verdict"
                ).fetchall()
            )
            result["input_type_counts"] = dict(
                db.execute(
                    "SELECT input_type, COUNT(*) FROM prediction_logs GROUP BY input_type"
                ).fetchall()
            )
        if "model_versions" in tables:
            result["model_version_count"] = int(
                db.execute("SELECT COUNT(*) FROM model_versions").fetchone()[0]
            )
    return result


def build_snapshot(db_path: Path, models_dir: Path) -> dict:
    health = run_healthcheck(db_path, models_dir)
    try:
        aggregates = collect_aggregates(db_path)
    except sqlite3.Error as exc:
        aggregates = {"error": type(exc).__name__}
        health["status"] = "fail"
    return {
        "service": "digital-kavach",
        "status": health["status"],
        "checked_at_unix": int(time.time()),
        "health": health,
        "aggregates": aggregates,
        "privacy": "Aggregate counts only; no message, URL, sender, or evidence content.",
    }


def send_email_alert(subject: str, body: str) -> tuple[bool, str]:
    """Send an alert using SMTP environment variables; never log secret values."""
    host = os.environ.get("DK_SMTP_HOST", "").strip()
    sender = os.environ.get("DK_SMTP_FROM", "").strip()
    recipients = [x.strip() for x in os.environ.get("DK_SMTP_TO", "").split(",") if x.strip()]
    if not host or not sender or not recipients:
        return False, "SMTP is not configured (DK_SMTP_HOST, DK_SMTP_FROM, DK_SMTP_TO)."

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = ", ".join(recipients)
    message.set_content(body)

    port = int(os.environ.get("DK_SMTP_PORT", "587"))
    username = os.environ.get("DK_SMTP_USER", "")
    password = os.environ.get("DK_SMTP_PASSWORD", "")
    timeout = 10
    try:
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout) as server:
                if username:
                    server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                if username:
                    server.login(username, password)
                server.send_message(message)
        return True, "sent"
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        return False, type(exc).__name__


def monitor_loop(
    db_path: Path, models_dir: Path, interval: int, stop_event: threading.Event | None = None
) -> None:
    """Poll health and email only on status transitions."""
    previous = None
    while stop_event is None or not stop_event.is_set():
        snapshot = build_snapshot(db_path, models_dir)
        current = snapshot["status"]
        if current != previous:
            if current != "ok":
                send_email_alert(
                    "[Digital Kavach] Local health alert",
                    f"Digital Kavach local health status: {current}\n"
                    f"Checked at (Unix): {snapshot['checked_at_unix']}\n"
                    "Open the local dashboard for redacted diagnostic details.",
                )
            elif previous is not None:
                send_email_alert(
                    "[Digital Kavach] Local health recovered",
                    "Digital Kavach local health checks have recovered.",
                )
            previous = current
        if stop_event is not None:
            if stop_event.wait(interval):
                break
        else:
            time.sleep(interval)


def make_handler(db_path: Path, models_dir: Path):
    class Handler(BaseHTTPRequestHandler):
        def _respond(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'",
            )
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path not in ("/", "/health", "/metrics"):
                self._respond(404, "application/json; charset=utf-8", b'{"error":"not found"}')
                return
            snapshot = build_snapshot(db_path, models_dir)
            if self.path in ("/health", "/metrics"):
                self._respond(
                    200,
                    "application/json; charset=utf-8",
                    json.dumps(snapshot, ensure_ascii=False).encode("utf-8"),
                )
                return
            payload = json.dumps(snapshot, ensure_ascii=False).replace("<", "\\u003c")
            page = (
                "<!doctype html><html lang='en'><meta charset='utf-8'>"
                "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                "<title>Digital Kavach local monitor</title>"
                "<style>body{font:16px system-ui;max-width:850px;margin:2rem auto;padding:0 1rem}"
                "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f4f6;padding:1rem}"
                ".hint{color:#555}</style><h1>Digital Kavach — local monitor</h1>"
                "<p class='hint'>Loopback dashboard. Aggregate operational data only; no message content.</p>"
                "<pre id='status'></pre><script>const data="
                + payload
                + ";document.getElementById('status').textContent=JSON.stringify(data,null,2);"
                "setTimeout(()=>location.reload(),30000);</script></html>"
            )
            self._respond(200, "text/html; charset=utf-8", page.encode("utf-8"))

        def log_message(self, fmt: str, *args) -> None:
            # Avoid routine request logging and accidental query-string disclosure.
            return

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db-path", type=Path, default=SETTINGS.resolved_db_path())
    parser.add_argument("--models-dir", type=Path, default=MODELS)
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Bind address; keep 127.0.0.1 unless a secured reverse proxy is configured.",
    )
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--interval", type=int, default=60)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.interval < 5:
        parser.error("port must be 1..65535 and interval must be at least 5 seconds")
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        parser.error("dashboard is unauthenticated and must bind to loopback only")

    thread = threading.Thread(
        target=monitor_loop,
        args=(args.db_path, args.models_dir, args.interval),
        daemon=True,
        name="digital-kavach-monitor",
    )
    thread.start()
    server = ThreadingHTTPServer(
        (args.host, args.port), make_handler(args.db_path, args.models_dir)
    )
    print(f"Digital Kavach local dashboard: http://{args.host}:{args.port}/")
    print("Keep this bound to 127.0.0.1; do not expose it directly to the internet.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
