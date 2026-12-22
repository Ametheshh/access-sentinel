"""Canonical, validated authentication events used by the Wazuh integration."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping


class EventValidationError(ValueError):
    """Raised when untrusted telemetry cannot be represented safely."""


def _text(value: Any, field_name: str, maximum: int = 512) -> str:
    if value is None:
        return "unknown"
    value = str(value).strip()
    if not value:
        return "unknown"
    if len(value) > maximum or any(ord(char) < 32 for char in value):
        raise EventValidationError(f"invalid {field_name}")
    return value


def _timestamp(value: Any) -> str:
    if not isinstance(value, str):
        raise EventValidationError("timestamp is required")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise EventValidationError("invalid ISO-8601 timestamp") from error
    if parsed.tzinfo is None:
        raise EventValidationError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class CanonicalAuthEvent:
    """A source-preserving event; ``unknown`` is never a fabricated observation."""

    event_id: str
    timestamp: str
    user_id: str
    source_ip: str = "unknown"
    hostname: str = "unknown"
    device_id: str = "unknown"
    operating_system: str = "unknown"
    authentication_result: str = "unknown"
    authentication_method: str = "unknown"
    event_type: str = "authentication"
    resource: str = "unknown"
    source_country: str = "unknown"
    privilege: str = "unknown"
    original_rule_id: str = "unknown"
    data_source: str = "wazuh"
    source_event_code: str = "unknown"
    actor_user_id: str = "unknown"
    target_user_id: str = "unknown"
    activity_class: str = "human"
    source_scope: str = "unknown"
    field_states: Mapping[str, str] = field(default_factory=dict)
    original_event_reference: str = "unknown"

    def __post_init__(self) -> None:
        object.__setattr__(self, "event_id", _text(self.event_id, "event_id", 128))
        object.__setattr__(self, "timestamp", _timestamp(self.timestamp))
        object.__setattr__(self, "user_id", _text(self.user_id, "user_id", 256))
        for name in (
            "source_ip", "hostname", "device_id", "operating_system",
            "authentication_method", "event_type", "resource", "source_country",
            "privilege", "original_rule_id", "data_source", "original_event_reference",
            "source_event_code",
            "actor_user_id", "target_user_id", "activity_class", "source_scope",
        ):
            object.__setattr__(self, name, _text(getattr(self, name), name))
        if self.authentication_result not in {"success", "failure", "unknown"}:
            raise EventValidationError("authentication_result must be success, failure, or unknown")
        invalid_states = set(self.field_states.values()) - {"observed", "derived", "missing", "unknown", "simulated"}
        if invalid_states:
            raise EventValidationError("invalid field state")

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
