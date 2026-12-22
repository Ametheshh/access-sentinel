"""Companion Streamlit SOC view for replayed or live Wazuh JSONL telemetry.

Run separately from app.py so the original synthetic/CERT dashboard remains
unchanged and Wazuh alerts can be inspected without loading its model artifacts.
"""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

from integrations.wazuh.adapter import WazuhAuthAdapter
from integrations.wazuh.dashboard import prepare_display_events
from integrations.wazuh.live import parse_stored_live_event
from integrations.wazuh.schema import EventValidationError


BASE_DIR = Path(__file__).resolve().parent
MAX_LINES = 100_000
SOURCES = {
    "Live (unvalidated)": ("data/wazuh_live/events.jsonl", "data/wazuh_live/alerts.jsonl"),
    "Replay": ("examples/wazuh_auth_alerts.jsonl", "data/access_sentinel_replay.jsonl"),
    "Synthetic fixture": ("data/wazuh_synthetic_lab/wazuh_synthetic_lab.jsonl", "data/wazuh_synthetic_lab/alerts.jsonl"),
}


def _workspace_path(value: str) -> Path:
    path = (BASE_DIR / value).resolve() if not Path(value).is_absolute() else Path(value).resolve()
    if BASE_DIR not in path.parents and path != BASE_DIR:
        raise ValueError("path must stay within the project directory")
    return path


def load_alerts(path: Path) -> pd.DataFrame:
    records = []
    with path.open(encoding="utf-8") as source:
        for index, line in enumerate(source):
            if index >= MAX_LINES:
                break
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("status") == "alert":
                record.setdefault("provenance", "replay")
                records.append(record)
    return pd.json_normalize(records)


def load_events(path: Path) -> pd.DataFrame:
    adapter = WazuhAuthAdapter()
    rows = []
    with path.open(encoding="utf-8") as source:
        for index, line in enumerate(source):
            if index >= MAX_LINES:
                break
            try:
                record = json.loads(line)
                event = parse_stored_live_event(record) or adapter.adapt(record)
            except (json.JSONDecodeError, TypeError, EventValidationError):
                continue
            if event:
                row = event.as_dict()
                row["provenance"] = str(record.get("provenance", "replay"))
                rows.append(row)
    return pd.DataFrame(rows)


st.set_page_config(page_title="Access Sentinel | Wazuh SOC", layout="wide")
st.title("Access Sentinel — Wazuh SOC mode")
st.caption("Companion view. Replay and synthetic fixtures are labelled; this is not a claim of live Wazuh validation.")

with st.sidebar:
    st.header("Telemetry source")
    default_mode = "Live (unvalidated)" if (BASE_DIR / SOURCES["Live (unvalidated)"][0]).is_file() else "Synthetic fixture"
    provenance = st.selectbox("Provenance", list(SOURCES), index=list(SOURCES).index(default_mode))
    default_events, default_alerts = SOURCES[provenance]
    event_file = st.text_input("Wazuh alert JSONL", default_events, key=f"events_{provenance}")
    alert_file = st.text_input("Access Sentinel alerts JSONL", default_alerts, key=f"alerts_{provenance}")

try:
    event_path, alert_path = _workspace_path(event_file), _workspace_path(alert_file)
except ValueError as error:
    st.error(str(error))
    st.stop()

events = load_events(event_path) if event_path.is_file() else pd.DataFrame()
alerts = load_alerts(alert_path) if alert_path.is_file() else pd.DataFrame()
observed_provenance = sorted(set(events.get("provenance", pd.Series(dtype=str)).dropna()) | set(alerts.get("provenance", pd.Series(dtype=str)).dropna()))
st.info(f"Selected source: **{provenance}**. Observed labels: **{', '.join(observed_provenance) if observed_provenance else 'none'}**. Missing files produce empty panels rather than invented metrics.")
if provenance == "Live (unvalidated)" and observed_provenance and observed_provenance != ["live-unvalidated"]:
    st.error("Selected live view contains non-live provenance; investigate the file paths before relying on it.")

if events.empty:
    st.warning("No supported authentication events found. Generate/replay a fixture or choose a valid JSONL file.")
else:
    stored_count = len(events)
    events = prepare_display_events(events).dropna(subset=["event_time"])
    auth_events = events[events["authentication_result"].isin(["success", "failure"])]
    success_count = int((events["authentication_result"] == "success").sum())
    failure_count = int((events["authentication_result"] == "failure").sum())
    other_count = len(events) - len(auth_events)
    categories = ["Success", "Failure", "Other observed event"]
    selected_categories = st.multiselect("Displayed outcome categories", categories, default=categories)
    displayed_events = events[events["outcome_category"].isin(selected_categories)]
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Stored canonical events", stored_count)
    col2.metric("Authentication outcomes", len(auth_events), help="Successful and failed authentication events only.")
    col3.metric("Other security events", other_count, help="Privilege assignments, account changes, and events without a success or failure outcome.")
    col4.metric("Displayed after filter", len(displayed_events))
    st.caption(f"Outcome totals before filtering: {success_count} successful, {failure_count} failed, {other_count} other security events. Event time is shown in UTC.")
    timeline = displayed_events.groupby([pd.Grouper(key="event_time", freq="1h"), "outcome_category"]).size().reset_index(name="events")
    st.plotly_chart(
        px.bar(
            timeline,
            x="event_time",
            y="events",
            color="outcome_category",
            category_orders={"outcome_category": categories},
            color_discrete_map={"Success": "#2e8b57", "Failure": "#c0392b", "Other observed event": "#d68a00"},
            title="Security-event timeline (UTC)",
            labels={"event_time": "Event time (UTC)", "events": "Events", "outcome_category": "Outcome category"},
        ),
        use_container_width=True,
    )
    display_columns = ["event_time", "provenance", "user_id", "hostname", "source_ip", "outcome_category", "event_category"]
    st.dataframe(
        displayed_events[display_columns].rename(
            columns={
                "event_time": "Event time (UTC)",
                "provenance": "Provenance",
                "user_id": "Primary principal",
                "hostname": "Host",
                "source_ip": "Source IP",
                "outcome_category": "Outcome",
                "event_category": "Event category",
            }
        ),
        use_container_width=True,
    )

st.header("Enriched alerts")
if alerts.empty:
    st.warning("No Access Sentinel alerts found. Run replay first; this is expected for normal-only telemetry.")
else:
    alerts["timestamp"] = pd.to_datetime(alerts["timestamp"], utc=True, errors="coerce")
    left, right = st.columns(2)
    left.plotly_chart(px.histogram(alerts, x="alert_type", color="severity", title="Rule versus ML alerts"), use_container_width=True)
    right.plotly_chart(px.histogram(alerts, x="source_ip", color="alert_type", title="Source IP analysis"), use_container_width=True)
    if "model.risk_score" in alerts:
        st.plotly_chart(px.histogram(alerts.dropna(subset=["model.risk_score"]), x="model.risk_score", title="ML anomaly score distribution (not probability)"), use_container_width=True)
    st.dataframe(alerts, use_container_width=True)

st.caption("For ML alerts, `model.isolation_forest_shap`—when available—explains Isolation Forest only. Reconstruction errors explain the autoencoder component; neither proves malicious intent.")
