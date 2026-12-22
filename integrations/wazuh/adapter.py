"""Adapt Wazuh alert JSON into canonical authentication events.

The adapter deliberately only accepts observed authentication outcomes.  It
does not infer a failed login from a logoff event or invent geographic data.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any, Mapping

from defusedxml import ElementTree

from .schema import CanonicalAuthEvent, EventValidationError


def _path(data: Mapping[str, Any], *keys: str) -> Any:
    current: Any = data
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def _first(data: Mapping[str, Any], paths: tuple[tuple[str, ...], ...]) -> Any:
    for path in paths:
        value = _path(data, *path)
        if value not in (None, "", "-"):
            return value
    return None


class WazuhAuthAdapter:
    """Parse Linux PAM/SSH and Windows Security events from Wazuh alert JSON."""

    WINDOWS_SUCCESS = {"4624"}
    WINDOWS_FAILURE = {"4625"}
    WINDOWS_PRIVILEGED = {"4672"}
    WINDOWS_ACCOUNT_CHANGE = {"4720", "4722", "4723", "4724", "4725", "4726", "4732", "4733"}
    MAX_XML_CHARS = 131_072
    SERVICE_PRINCIPALS = {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}

    def parse_line(self, line: str) -> CanonicalAuthEvent | None:
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as error:
            raise EventValidationError("malformed JSON") from error
        if not isinstance(payload, Mapping):
            raise EventValidationError("Wazuh alert must be a JSON object")
        return self.adapt(payload)

    def adapt(self, payload: Mapping[str, Any]) -> CanonicalAuthEvent | None:
        event, _ = self.adapt_with_reason(payload)
        return event

    def adapt_with_reason(self, payload: Mapping[str, Any]) -> tuple[CanonicalAuthEvent | None, str | None]:
        # Avoid re-processing our own alert file if it is collected by Wazuh.
        if _path(payload, "integration") == "access-sentinel":
            return None, "feedback_loop"

        event_id = _first(payload, (("wazuh", "event", "id"), ("event", "id"), ("id",)))
        timestamp = _first(payload, (("event", "start"), ("@timestamp",), ("timestamp",)))
        rule_id = _path(payload, "rule", "id")
        event_code = _first(payload, (("event", "code"), ("data", "win", "system", "eventID"), ("data", "event_id")))
        xml_fields = self._xml_fields(_path(payload, "event", "original"))
        if event_code is None:
            event_code = xml_fields.get("EventID")
        description = str(_path(payload, "rule", "description") or "").lower()
        groups = " ".join(str(v) for v in (_path(payload, "rule", "groups") or [] if isinstance(_path(payload, "rule", "groups"), list) else []))

        event_outcome = _path(payload, "event", "outcome")
        event_category = _path(payload, "event", "category")
        result, event_type = self._classify(event_code, description, groups, event_outcome, event_category)
        if result is None:
            return None, "logoff" if event_type == "logoff" else "unsupported_event"

        target_user = _first(payload, (
            ("user", "target", "name"),
            ("data", "win", "eventdata", "TargetUserName"),
        )) or xml_fields.get("TargetUserName")
        actor_user = _first(payload, (
            ("user", "name"), ("data", "win", "eventdata", "SubjectUserName"),
            ("data", "srcuser"), ("data", "user"),
        )) or xml_fields.get("SubjectUserName")
        user = target_user or actor_user
        if user in (None, "-"):
            # Do not invent an identity. Unsupported anonymous events are not
            # useful for per-user authentication analytics.
            return None, "missing_principal"
        source_ip = _first(payload, (
            ("source", "ip"), ("data", "win", "eventdata", "IpAddress"), ("data", "srcip"), ("data", "src_ip"),
        )) or xml_fields.get("IpAddress")
        hostname = _first(payload, (
            ("host", "name"), ("wazuh", "agent", "name"), ("agent", "name"),
            ("data", "win", "system", "computer"), ("manager", "name"),
        )) or xml_fields.get("Computer")
        device_id = _first(payload, (
            ("wazuh", "agent", "id"), ("agent", "id"), ("data", "win", "eventdata", "WorkstationName"), ("data", "srchostname"),
        )) or xml_fields.get("WorkstationName")
        method = _first(payload, (("data", "win", "eventdata", "LogonType"), ("data", "program_name"), ("decoder", "name"))) or xml_fields.get("LogonType")
        resource = _first(payload, (("data", "resource"), ("data", "dstuser")))
        os_name = "Windows" if event_code else "Linux"
        privilege = "privileged" if event_type == "privileged_logon" else None
        activity_class = self._activity_class(actor_user, target_user, user)
        source_scope = self._source_scope(source_ip)
        stable_reference = str(event_id or "")
        if not stable_reference:
            stable_reference = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        generated_id = hashlib.sha256(stable_reference.encode("utf-8")).hexdigest()[:32]
        values = {
            "source_ip": source_ip, "hostname": hostname, "device_id": device_id,
            "operating_system": os_name, "authentication_method": method,
            "resource": resource, "privilege": privilege, "original_rule_id": rule_id,
            "source_event_code": event_code,
            "actor_user_id": actor_user, "target_user_id": target_user,
            "activity_class": activity_class, "source_scope": source_scope,
        }
        states = {name: ("observed" if value not in (None, "", "-") else "missing") for name, value in values.items()}
        # These values classify observed telemetry. They are not enrichment.
        states["activity_class"] = "derived"
        states["source_scope"] = "derived" if source_ip not in (None, "", "-") else "missing"
        states["source_country"] = "unknown"
        return CanonicalAuthEvent(
            event_id=generated_id,
            timestamp=str(timestamp or ""),
            user_id=str(user),
            source_ip=source_ip or "unknown",
            hostname=hostname or "unknown",
            device_id=device_id or "unknown",
            operating_system=os_name,
            authentication_result=result,
            authentication_method=method or "unknown",
            event_type=event_type,
            resource=resource or "unknown",
            privilege=privilege or "unknown",
            original_rule_id=rule_id or "unknown",
            source_event_code=str(event_code) if event_code not in (None, "", "-") else "unknown",
            actor_user_id=actor_user or "unknown",
            target_user_id=target_user or "unknown",
            activity_class=activity_class,
            source_scope=source_scope,
            field_states=states,
            original_event_reference=str(event_id or "derived:" + generated_id),
        ), None

    def _xml_fields(self, original: Any) -> dict[str, str]:
        if not isinstance(original, str) or not original.lstrip().startswith("<"):
            return {}
        if len(original) > self.MAX_XML_CHARS:
            raise EventValidationError("event.original XML exceeds limit")
        try:
            root = ElementTree.fromstring(original)
        except ElementTree.ParseError as error:
            raise EventValidationError("malformed event.original XML") from error
        fields: dict[str, str] = {}
        for element in root.iter():
            name = element.attrib.get("Name")
            if name and element.text and len(fields) < 128:
                fields[name] = element.text.strip()
            if element.tag.rsplit("}", 1)[-1] == "EventID" and element.text:
                fields["EventID"] = element.text.strip()
            if element.tag.rsplit("}", 1)[-1] == "Computer" and element.text:
                fields["Computer"] = element.text.strip()
        return fields

    def _activity_class(self, actor: Any, target: Any, user: Any) -> str:
        principals = {str(value).strip().upper() for value in (actor, target, user) if value not in (None, "", "-")}
        if principals & self.SERVICE_PRINCIPALS or any(value.endswith("$") for value in principals):
            return "system_or_service"
        return "human"

    @staticmethod
    def _source_scope(source_ip: Any) -> str:
        if source_ip in (None, "", "-"):
            return "unknown"
        try:
            return "loopback" if ipaddress.ip_address(str(source_ip)).is_loopback else "remote"
        except ValueError:
            return "unknown"

    def _classify(self, event_code: Any, description: str, groups: str, outcome: Any = None, category: Any = None) -> tuple[str | None, str]:
        code = str(event_code) if event_code is not None else ""
        if code in self.WINDOWS_SUCCESS:
            return "success", "windows_logon"
        if code in self.WINDOWS_FAILURE:
            return "failure", "windows_logon"
        if code in self.WINDOWS_PRIVILEGED:
            # 4672 is a privilege assignment, not another authentication.
            return "unknown", "privileged_logon"
        if code in self.WINDOWS_ACCOUNT_CHANGE:
            return "unknown", "account_change"
        text = f"{description} {groups}".lower().replace("_", " ")
        if "logoff" in text or "session closed" in text:
            return None, "logoff"
        if any(token in text for token in ("authentication failure", "authentication failed", "failed password", "invalid user", "login failed")):
            return "failure", "linux_authentication"
        if any(token in text for token in ("accepted password", "accepted publickey", "authentication succeeded", "session opened")):
            return "success", "linux_authentication"
        categories = " ".join(category) if isinstance(category, list) else str(category or "")
        if "authentication" in categories.lower() and str(outcome).lower() in {"success", "failure"}:
            return str(outcome).lower(), "ecs_authentication"
        return None, "unknown"
