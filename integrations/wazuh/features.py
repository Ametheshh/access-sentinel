"""Causal, stateful features for live Wazuh authentication telemetry."""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .schema import CanonicalAuthEvent


@dataclass
class UserState:
    events: deque[CanonicalAuthEvent] = field(default_factory=deque)
    seen_devices: set[str] = field(default_factory=set)
    seen_hours: list[int] = field(default_factory=list)


class StatefulFeatureBuilder:
    """Computes features from prior events only; late events are not rewritten."""

    def __init__(self, max_events_per_user: int = 500) -> None:
        self._users: dict[str, UserState] = defaultdict(UserState)
        self.max_events_per_user = max_events_per_user

    @staticmethod
    def _time(event: CanonicalAuthEvent) -> datetime:
        return datetime.fromisoformat(event.timestamp.replace("Z", "+00:00")).astimezone(timezone.utc)

    def transform(self, event: CanonicalAuthEvent) -> dict[str, float]:
        state = self._users[event.user_id]
        now = self._time(event)
        prior = [old for old in state.events if self._time(old) <= now]
        hour = now.hour
        last = prior[-1] if prior else None
        last_time = self._time(last) if last else None
        one_hour = now - timedelta(hours=1)
        day = now - timedelta(hours=24)
        recent = [old for old in prior if self._time(old) >= one_hour]
        daily = [old for old in prior if self._time(old) >= day]
        baseline_hour = sum(state.seen_hours) / len(state.seen_hours) if state.seen_hours else float(hour)
        features = {
            "hour": float(hour),
            "is_business_hours": float(8 <= hour < 18),
            "time_since_last_login_hours": (now - last_time).total_seconds() / 3600 if last_time else 0.0,
            "login_count_1h_before_event": float(len(recent)),
            "failure_rate_24h_before_event": (sum(old.authentication_result == "failure" for old in daily) / len(daily)) if daily else 0.0,
            "new_device": float(event.device_id != "unknown" and event.device_id not in state.seen_devices),
            "hour_deviation_from_prior_baseline": abs(hour - baseline_hour) / 12.0,
            "cold_start": float(not prior),
            "late_or_out_of_order": float(bool(last_time and now < last_time)),
        }
        # State is updated after the calculation so the event cannot influence itself.
        state.events.append(event)
        state.seen_hours.append(hour)
        if event.device_id != "unknown":
            state.seen_devices.add(event.device_id)
        while len(state.events) > self.max_events_per_user:
            state.events.popleft()
        return features


def model_feature_values(event: CanonicalAuthEvent, features: dict[str, float]) -> dict[str, float]:
    """Add current-event fields needed by the Wazuh ML schema.

    The stateful values are already derived from prior events. These three
    fields are observed classifications of the current event, not fabricated
    enrichment values.
    """
    values = dict(features)
    values["is_authentication_failure"] = float(event.authentication_result == "failure")
    values["is_privileged_logon"] = float(event.event_type == "privileged_logon")
    values["is_windows_event"] = float(event.operating_system == "Windows")
    return values
