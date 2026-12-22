"""Evidence-based detections independent of ML model availability."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta

from .schema import CanonicalAuthEvent


class AuthenticationDetections:
    def __init__(self) -> None:
        self._failures: dict[str, deque[CanonicalAuthEvent]] = defaultdict(deque)

    @staticmethod
    def _time(event: CanonicalAuthEvent) -> datetime:
        return datetime.fromisoformat(event.timestamp.replace("Z", "+00:00"))

    def evaluate(self, event: CanonicalAuthEvent) -> list[dict[str, str]]:
        findings: list[dict[str, str]] = []
        if event.authentication_result == "failure" and event.source_scope != "loopback" and event.activity_class == "human":
            history = self._failures[event.source_ip]
            history.append(event)
            cutoff = self._time(event) - timedelta(minutes=15)
            while history and self._time(history[0]) < cutoff:
                history.popleft()
            users = {item.user_id for item in history}
            if len(users) >= 5:
                findings.append({"name": "password_spraying", "mitre": "T1110.003", "evidence": "five or more distinct users failed from one source IP in 15 minutes"})
            elif len(history) >= 8:
                findings.append({"name": "brute_force", "mitre": "T1110", "evidence": "eight or more failures from one source IP in 15 minutes"})
        if event.event_type == "privileged_logon":
            if event.activity_class == "system_or_service":
                findings.append({"name": "privileged_service_assignment", "mitre": "", "severity": "info", "evidence": "observed SYSTEM/service privilege assignment; retained for review"})
            else:
                findings.append({"name": "privileged_logon", "mitre": "", "severity": "medium", "evidence": "observed privileged logon; analyst review required"})
        return findings
