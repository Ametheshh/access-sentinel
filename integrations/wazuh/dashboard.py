"""Display-only normalization for the Wazuh SOC dashboard."""

from __future__ import annotations

import pandas as pd


EVENT_CATEGORY_LABELS = {
    "ecs_authentication": "ECS authentication",
    "windows_logon": "Windows authentication",
    "linux_authentication": "Linux authentication",
    "privileged_logon": "Privilege assignment",
    "account_change": "Account change",
}


def prepare_display_events(events: pd.DataFrame) -> pd.DataFrame:
    """Add safe dashboard labels and parse mixed ISO-8601 timestamps as UTC."""
    display = events.copy()
    display["event_time"] = pd.to_datetime(display["timestamp"], format="mixed", utc=True, errors="coerce")
    outcomes = display["authentication_result"].fillna("unknown")
    display["outcome_category"] = outcomes.map(
        {"success": "Success", "failure": "Failure"}
    ).fillna("Other observed event")
    display["event_category"] = display["event_type"].map(EVENT_CATEGORY_LABELS).fillna("Other security event")
    return display
