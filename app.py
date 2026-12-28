"""Streamlit interface for the Digital Kavach offline scam-detection engine.

Run from the repository root with: streamlit run app.py
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import streamlit as st

ROOT = Path(__file__).resolve().parent


@st.cache_resource(show_spinner=False)
def get_engine():
    """Reuse the in-process detector; disable raw-input prediction logging in the UI."""
    from detection.risk_engine import RiskEngine

    return RiskEngine(log_predictions=False)


def scan_input(value: str, scan_type: str, sender: str | None = None) -> dict[str, Any]:
    """Run one scan through the existing engine without logging raw UI input."""
    if not isinstance(value, str):
        raise TypeError("Scan input must be text")
    if not value.strip():
        raise ValueError("Enter a message, URL or QR payload first.")
    result = get_engine().scan(value, scan_type, sender=sender.strip() or None if sender else None)
    return result.as_dict()


def get_runtime_status() -> dict[str, Any]:
    """Read model metadata and database counts without deserializing model files."""
    from config.settings import MODELS
    from database.repository import Repository
    from models.prediction import available_models, load_metadata

    models = []
    for name in available_models():
        metadata = load_metadata(name)
        models.append(
            {
                "name": name,
                "metadata_present": bool(metadata),
                "trained_at": metadata.get("trained_at")
                or metadata.get("created_at")
                or "Not recorded",
                "dataset_hashes": len(metadata.get("dataset_sha256", {})),
                "path": str(MODELS / f"{name}.joblib"),
            }
        )
    try:
        database_counts = Repository().counts()
        database_status = "Available"
    except Exception as exc:  # noqa: BLE001 - status page must remain usable without DB
        database_counts = {}
        database_status = f"Unavailable ({type(exc).__name__})"
    return {
        "models": models,
        "database_counts": database_counts,
        "database_status": database_status,
    }


def render_result(result: dict[str, Any]) -> None:
    verdict = str(result.get("verdict", "UNVERIFIED")).upper()
    score = float(result.get("risk_score", 0.0))
    confidence = float(result.get("confidence", 0.0))
    colors = {"SCAM": "🔴", "SUSPICIOUS": "🟠", "SAFE": "🟢", "UNVERIFIED": "⚪"}
    st.subheader(f"{colors.get(verdict, '⚪')} {verdict}")
    c1, c2, c3 = st.columns(3)
    c1.metric("Risk score", f"{score:.1f} / 100")
    c2.metric("Confidence indicator", f"{confidence * 100:.0f}%")
    c3.metric("Input analysed", str(result.get("input_type", "unknown")).title())
    st.progress(max(0.0, min(1.0, score / 100.0)))
    st.info(result.get("explanation", "No explanation was returned."))
    st.markdown("**Recommended action**")
    st.write(result.get("recommended_action", "Verify through official channels."))
    dimensions = result.get("dimensions") or {}
    if dimensions:
        st.markdown("**Risk dimensions**")
        st.bar_chart({k.replace("_", " ").title(): float(v) for k, v in dimensions.items()})
    indicators = result.get("matched_indicators") or []
    st.markdown(f"**Matched evidence ({len(indicators)})**")
    if indicators:
        st.dataframe(indicators, use_container_width=True, hide_index=True)
    else:
        st.caption("No indicators were matched. This is not proof that the content is safe.")
    with st.expander("Technical details"):
        st.json(
            {
                "model_version": result.get("model_version", "none"),
                "evidence_sources": result.get("evidence_sources", []),
                "sender_authenticity": result.get("sender_authenticity", "not_assessed"),
                "timestamp": result.get("timestamp"),
            }
        )


def main() -> None:
    st.set_page_config(
        page_title="Digital Kavach", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded"
    )
    st.markdown(
        """
    <style>
      .block-container {padding-top: 2rem; padding-bottom: 3rem; max-width: 1250px;}
      [data-testid="stMetric"] {background: rgba(128,128,128,.08); padding: 14px; border-radius: 12px;}
      .dk-subtitle {color: var(--text-color); opacity: .72; margin-top: -12px;}
    </style>
    """,
        unsafe_allow_html=True,
    )
    st.title("🛡️ Digital Kavach")
    st.markdown(
        '<p class="dk-subtitle">Offline-first scam and phishing analysis • Local Python engine • No paid AI API</p>',
        unsafe_allow_html=True,
    )

    with st.sidebar:
        st.header("Scanner")
        scan_type = st.selectbox(
            "Analysis type", ["auto", "message", "url", "qr"], format_func=lambda x: x.upper()
        )
        st.caption("Auto detects a plain URL or analyses other content as a message.")
        sender = st.text_input("Sender (optional)", placeholder="e.g. BANK or unknown number")
        st.divider()
        st.caption(
            "Privacy: this UI disables prediction-log writes. Submitted content is processed locally by the detector."
        )

    scan_tab, status_tab, about_tab = st.tabs(["🔍 Scan", "📊 System status", "ℹ️ About"])
    with scan_tab:
        st.subheader("Check a suspicious message or link")
        value = st.text_area(
            "Paste message, email, URL or QR payload",
            height=190,
            placeholder="Example: Your bank account will be blocked. Verify immediately at https://example.com",
            help="Do not paste passwords, OTPs, PINs or other secrets.",
        )
        left, right = st.columns([1, 4])
        with left:
            scan_clicked = st.button("Analyse safely", type="primary", use_container_width=True)
        with right:
            st.caption(
                "Submitted URLs are analysed by the local engine; the UI does not open them."
            )
        if scan_clicked:
            if not value.strip():
                st.warning("Enter a message, URL or QR payload first.")
            else:
                try:
                    with st.spinner("Analysing with local detection rules and available models…"):
                        st.session_state["dk_last_result"] = scan_input(value, scan_type, sender)
                    st.session_state["dk_last_input_type"] = scan_type
                except (TypeError, ValueError) as exc:
                    st.error(str(exc))
                except Exception as exc:  # noqa: BLE001
                    st.error(
                        f"Analysis could not complete ({type(exc).__name__}). Treat the input as unverified."
                    )
        previous = st.session_state.get("dk_last_result")
        if previous:
            st.divider()
            render_result(previous)

    with status_tab:
        st.subheader("Local engine status")
        if st.button("Refresh status"):
            st.cache_data.clear()
        try:
            status = get_runtime_status()
            a, b = st.columns(2)
            a.metric("Loaded detector", "Ready")
            b.metric("Prediction logging", "Disabled in this UI")
            st.write(f"**Database:** {status['database_status']}")
            if status["database_counts"]:
                st.dataframe(
                    [
                        {"table": key, "records": value}
                        for key, value in status["database_counts"].items()
                    ],
                    use_container_width=True,
                    hide_index=True,
                )
            st.markdown("**Model artifacts found**")
            if status["models"]:
                st.dataframe(status["models"], use_container_width=True, hide_index=True)
            else:
                st.info(
                    "No saved .joblib model artifacts found. Rule and knowledge-base detection remains available."
                )
        except Exception as exc:  # noqa: BLE001
            st.warning(f"Some status information is unavailable ({type(exc).__name__}).")

    with about_tab:
        st.subheader("What this tool does")
        st.markdown("""
        - Analyses suspicious messages, embedded links, URLs, domains and QR payloads.
        - Combines explainable detection rules, offline threat intelligence and available locally trained models.
        - Shows evidence and a recommended next step instead of only returning a label.
        - Runs locally; it does not require a paid AI service.
        
        **Important:** Digital Kavach is an assistive screening tool, not a guarantee that a message or website is safe. A SAFE result is not proof of legitimacy. Verify financial requests using the organisation's official app or trusted phone number.
        
        If money has been lost to cyber fraud in India, contact your bank immediately and call **1930** or report at [cybercrime.gov.in](https://cybercrime.gov.in).
        """)
        st.code("streamlit run app.py", language="powershell")


if __name__ == "__main__":
    main()
