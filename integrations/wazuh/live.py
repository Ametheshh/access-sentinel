"""Read-only, bounded live Wazuh 5 collection with durable local checkpoints."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

from .adapter import WazuhAuthAdapter
from .client import WazuhClientConfig, WazuhClientError, WazuhIndexerClient
from .detections import AuthenticationDetections
from .features import StatefulFeatureBuilder, model_feature_values
from .schema import CanonicalAuthEvent, EventValidationError
from .state import LiveCollectionState, PersistentDeduplicator

DEFAULT_ENDPOINT = "https://127.0.0.1:19200"
DEFAULT_CA = Path("~/Downloads/indexer-ca.pem")
DEFAULT_USER = "access_sentinel_reader"
MAX_OUTPUT_BYTES = 64 * 1024 * 1024


def parse_stored_live_event(record: Mapping[str, Any]) -> CanonicalAuthEvent | None:
    """Deserialize the minimal canonical wrapper written by ``LiveCollector``."""
    value = record.get("canonical_event")
    if not isinstance(value, Mapping):
        return None
    return CanonicalAuthEvent(**value)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp has no timezone")
    return parsed.astimezone(timezone.utc)


class LiveCollector:
    """Process only canonical local data; it never trains or loads a live model."""

    def __init__(self, client: WazuhIndexerClient, data_dir: Path = Path("data/wazuh_live"), state_dir: Path = Path("data/wazuh_state"), overlap_seconds: int = 300, retention_days: int = 7) -> None:
        if not 0 <= overlap_seconds <= 3_600 or not 1 <= retention_days <= 90:
            raise ValueError("overlap_seconds must be 0..3600 and retention_days must be 1..90")
        self.client = client
        self.data_dir, self.state_dir = data_dir, state_dir
        self.overlap = timedelta(seconds=overlap_seconds)
        self.retention_days = retention_days
        self.events_path = data_dir / "events.jsonl"
        self.alerts_path = data_dir / "alerts.jsonl"
        self.state = LiveCollectionState(state_dir / "collector.json")
        self.deduplicator = PersistentDeduplicator(state_dir / "event-ids.json", capacity=50_000)
        self.alert_deduplicator = PersistentDeduplicator(state_dir / "alert-ids.json", capacity=50_000)
        self.adapter, self.features, self.detections = WazuhAuthAdapter(), StatefulFeatureBuilder(), AuthenticationDetections()
        self._checked = False

    def check(self) -> dict[str, str]:
        mapping = self.client.verify_mapping()
        self.client.verify_pagination()
        self._checked = True
        return mapping

    def _lower_bound(self, checkpoint: dict[str, object] | None) -> str | None:
        if not checkpoint:
            return None
        value = checkpoint.get("timestamp")
        if not isinstance(value, str):
            raise WazuhClientError("live checkpoint timestamp is invalid")
        return (_as_utc(value) - self.overlap).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _append(path: Path, record: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8", newline="\n") as output:
            output.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
            output.flush()
            os.fsync(output.fileno())

    @staticmethod
    def _record_identifier(record: Mapping[str, Any], key: str) -> str | None:
        value = record.get(key)
        if isinstance(value, str) and value:
            return value
        if key == "event_id" and isinstance(record.get("canonical_event"), Mapping):
            nested = record["canonical_event"].get("event_id")
            return nested if isinstance(nested, str) and nested else None
        return None

    def _append_unique(self, path: Path, record: dict[str, Any], key: str) -> bool:
        identifier = self._record_identifier(record, key)
        if not identifier:
            raise WazuhClientError(f"live {key} is missing")
        if path.exists():
            with path.open(encoding="utf-8") as source:
                for line in source:
                    try:
                        existing = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(existing, Mapping) and self._record_identifier(existing, key) == identifier:
                        return False
        self._append(path, record)
        return True

    @staticmethod
    def _event_record(event: CanonicalAuthEvent) -> dict[str, Any]:
        return {
            "integration": "access-sentinel", "provenance": "live-unvalidated",
            "event_id": event.event_id, "source_event_code": event.source_event_code,
            "canonical_event": event.as_dict(),
        }

    @staticmethod
    def _alert_record(event: CanonicalAuthEvent, finding: Mapping[str, str], features: dict[str, float]) -> dict[str, Any]:
        alert_id = hashlib.sha256(f"{event.event_id}:{finding['name']}:rules-v1".encode("utf-8")).hexdigest()[:24]
        return {
            "integration": "access-sentinel", "provenance": "live-unvalidated", "alert_type": "rule", "status": "alert",
            "alert_id": alert_id,
            "timestamp": event.timestamp, "original_event_reference": event.original_event_reference,
            "user": event.user_id, "host": event.hostname, "source_ip": event.source_ip,
            "severity": finding.get("severity") or ("high" if finding["name"] in {"password_spraying", "brute_force"} else "medium"),
            "detection_name": finding["name"], "detection_reason": finding["evidence"],
            "mitre_techniques": [finding["mitre"]] if finding["mitre"] else [], "anomaly_score": None,
            "features": features, "data_quality": event.field_states,
            "recommended_investigation": "Verify the source Wazuh event and context. Rule evidence is not proof of malicious activity.",
        }

    def _recover_inflight(self) -> None:
        inflight = self.state.load().get("inflight")
        if inflight is None:
            return
        if not isinstance(inflight, Mapping) or not isinstance(inflight.get("event"), Mapping) or not isinstance(inflight.get("alerts"), list):
            raise WazuhClientError("live transaction journal is invalid")
        event_record = dict(inflight["event"])
        event_id = self._record_identifier(event_record, "event_id")
        if not event_id:
            raise WazuhClientError("live transaction is missing an event ID")
        self._append_unique(self.events_path, event_record, "event_id")
        for alert in inflight["alerts"]:
            if not isinstance(alert, Mapping):
                raise WazuhClientError("live transaction contains an invalid alert")
            alert_record = dict(alert)
            alert_id = self._record_identifier(alert_record, "alert_id")
            if not alert_id:
                raise WazuhClientError("live transaction is missing an alert ID")
            self._append_unique(self.alerts_path, alert_record, "alert_id")
            self.alert_deduplicator.add(alert_id)
        self.alert_deduplicator.flush()
        self.deduplicator.add(event_id)
        self.deduplicator.flush()
        self.state.clear_inflight()

    def _commit_event(self, event: CanonicalAuthEvent, alerts: list[dict[str, Any]]) -> int:
        event_record = self._event_record(event)
        self.state.begin_event({"event": event_record, "alerts": alerts})
        self._append_unique(self.events_path, event_record, "event_id")
        written_alerts = 0
        for alert in alerts:
            alert_id = self._record_identifier(alert, "alert_id")
            if not alert_id:
                raise WazuhClientError("generated alert is missing an alert ID")
            if not self.alert_deduplicator.contains(alert_id):
                if self._append_unique(self.alerts_path, alert, "alert_id"):
                    written_alerts += 1
                self.alert_deduplicator.add(alert_id)
        self.alert_deduplicator.flush()
        self.deduplicator.add(event.event_id)
        self.deduplicator.flush()
        self.state.clear_inflight()
        return written_alerts

    def collect_once(self, page_size: int = 250, max_events: int = 1_000) -> dict[str, Any]:
        if not 1 <= max_events <= 10_000:
            raise ValueError("max_events must be between 1 and 10000")
        if not self._checked:
            self.check()
        self._recover_inflight()
        saved = self.state.load()
        checkpoint = saved.get("checkpoint")
        if checkpoint is not None and not isinstance(checkpoint, dict):
            raise WazuhClientError("live checkpoint is invalid")
        stats: dict[str, Any] = {"seen": 0, "accepted": 0, "duplicates": 0, "rejected": 0, "skipped": 0, "alerts": 0, "skipped_by_reason": {}}
        for page in self.client.iter_pages(page_size, self._lower_bound(checkpoint)):
            last_consumed: dict[str, Any] | None = None
            for hit in page:
                if stats["seen"] >= max_events:
                    break
                stats["seen"] += 1
                last_consumed = hit
                try:
                    event, skipped_reason = self.adapter.adapt_with_reason(hit["source"])
                except EventValidationError:
                    stats["rejected"] += 1
                    continue
                if event is None:
                    stats["skipped"] += 1
                    reason = skipped_reason or "unsupported_event"
                    stats["skipped_by_reason"][reason] = stats["skipped_by_reason"].get(reason, 0) + 1
                    continue
                if self.deduplicator.contains(event.event_id):
                    stats["duplicates"] += 1
                    continue
                features = model_feature_values(event, self.features.transform(event))
                alerts = [self._alert_record(event, finding, features) for finding in self.detections.evaluate(event)]
                stats["alerts"] += self._commit_event(event, alerts)
                stats["accepted"] += 1
            if last_consumed is None:
                break
            sort = last_consumed["sort"]
            index_timestamp = last_consumed["source"].get("@timestamp")
            if not isinstance(sort, list) or not sort or not isinstance(index_timestamp, str):
                raise WazuhClientError("search result does not provide a source timestamp and stable sort values")
            # The raw `sort` array retains the exact date_nanos token used by
            # search_after. The source timestamp is only a conservative
            # five-minute overlap boundary on the next independent run.
            _as_utc(index_timestamp)
            checkpoint = {"timestamp": index_timestamp, "sort": sort, "updated_at": _utc_now().isoformat().replace("+00:00", "Z")}
            self.state.save(checkpoint, stats)
            if stats["seen"] >= max_events:
                break
        self._enforce_retention(self.events_path)
        self._enforce_retention(self.alerts_path)
        return stats

    def _enforce_retention(self, path: Path) -> None:
        if not path.exists():
            return
        cutoff = _utc_now() - timedelta(days=self.retention_days)
        kept: list[str] = []
        total = 0
        changed = path.stat().st_size > MAX_OUTPUT_BYTES
        for line in reversed(path.read_text(encoding="utf-8").splitlines()):
            try:
                record = json.loads(line)
                timestamp = record.get("timestamp")
                if timestamp is None and isinstance(record.get("canonical_event"), dict):
                    timestamp = record["canonical_event"].get("timestamp")
                if not isinstance(timestamp, str) or _as_utc(timestamp) < cutoff:
                    changed = True
                    continue
            except (ValueError, json.JSONDecodeError, AttributeError, TypeError):
                changed = True
                continue
            encoded = (line + "\n").encode("utf-8")
            if total + len(encoded) > MAX_OUTPUT_BYTES:
                changed = True
                break
            kept.append(line)
            total += len(encoded)
        if not changed:
            return
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.write_text("\n".join(reversed(kept)) + ("\n" if kept else ""), encoding="utf-8")
        os.replace(temporary, path)


def _resolve_value(args: argparse.Namespace, attribute: str, environment: str, default: str | None) -> tuple[str | None, str]:
    cli_value = getattr(args, attribute)
    if cli_value is not None:
        return cli_value, "cli"
    environment_value = os.environ.get(environment)
    if environment_value is not None:
        return environment_value, f"environment:{environment}"
    return default, "default"


def _resolve_connection_args(args: argparse.Namespace) -> dict[str, str]:
    """Resolve CLI over environment over defaults; .env is deliberately never loaded."""
    endpoint, endpoint_source = _resolve_value(args, "endpoint", "WAZUH_INDEXER_URL", DEFAULT_ENDPOINT)
    username, username_source = _resolve_value(args, "username", "WAZUH_INDEXER_USERNAME", DEFAULT_USER)
    ca, ca_source = _resolve_value(args, "ca", "WAZUH_INDEXER_CA", str(DEFAULT_CA))
    ca_sha256, ca_sha256_source = _resolve_value(args, "ca_sha256", "WAZUH_INDEXER_CA_SHA256", None)
    index_pattern, index_pattern_source = _resolve_value(args, "index_pattern", "WAZUH_INDEX_PATTERN", "wazuh-events-v5*")
    return {
        "endpoint": str(endpoint), "endpoint_source": endpoint_source,
        "username": str(username), "username_source": username_source,
        "ca": str(ca), "ca_source": ca_source,
        "ca_sha256": str(ca_sha256) if ca_sha256 is not None else "",
        "ca_sha256_source": ca_sha256_source,
        "index_pattern": str(index_pattern), "index_pattern_source": index_pattern_source,
    }


def _diagnostic_printer(args: argparse.Namespace, values: dict[str, str], credential_source: str) -> None:
    if not args.diagnose:
        return
    dotenv = "present-but-ignored" if Path(".env").is_file() else "absent"
    print(
        "diagnostic config "
        f"username={values['username']} username_source={values['username_source']} "
        f"endpoint={values['endpoint']} endpoint_source={values['endpoint_source']} "
        f"index_pattern={values['index_pattern']} index_pattern_source={values['index_pattern_source']} "
        f"credential_source={credential_source} dotenv={dotenv}"
    )


def _client_from_args(args: argparse.Namespace) -> WazuhIndexerClient:
    values = _resolve_connection_args(args)
    password = os.environ.get("WAZUH_INDEXER_PASSWORD")
    credential_source = "environment:WAZUH_INDEXER_PASSWORD" if password else "interactive:getpass"
    _diagnostic_printer(args, values, credential_source)
    if not password:
        password = getpass.getpass("Wazuh indexer password: ")
    config = WazuhClientConfig(
        values["endpoint"], values["username"], password, Path(values["ca"]).expanduser(), values["index_pattern"],
        args.connect_timeout, args.read_timeout, args.retries, ca_sha256=values["ca_sha256"] or None,
    )
    diagnostic = (lambda message: print(f"diagnostic request {message}")) if args.diagnose else None
    return WazuhIndexerClient(config, diagnostic=diagnostic)


def _collector_from_args(args: argparse.Namespace) -> LiveCollector:
    return LiveCollector(_client_from_args(args), Path(args.data_dir), Path(args.state_dir), args.overlap_seconds, args.retention_days)


def _add_connection_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--endpoint")
    parser.add_argument("--username")
    parser.add_argument("--ca")
    parser.add_argument("--ca-sha256")
    parser.add_argument("--index-pattern")
    parser.add_argument("--connect-timeout", type=float, default=5.0)
    parser.add_argument("--read-timeout", type=float, default=20.0)
    parser.add_argument("--retries", type=int, default=2)
    parser.add_argument("--data-dir", default="data/wazuh_live")
    parser.add_argument("--state-dir", default="data/wazuh_state")
    parser.add_argument("--overlap-seconds", type=int, default=300)
    parser.add_argument("--retention-days", type=int, default=7)
    parser.add_argument("--diagnose", action="store_true", help="Print effective non-secret configuration and request status lines")


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only live Wazuh 5 collector; no model training or response actions.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("check", "inspect-auth", "collect", "follow"):
        command = commands.add_parser(name)
        _add_connection_args(command)
        if name == "inspect-auth":
            command.add_argument("--max-streams", type=int, default=100)
        if name != "check":
            if name == "inspect-auth":
                continue
            command.add_argument("--page-size", type=int, default=250)
            command.add_argument("--max-events", type=int, default=1_000)
        if name == "follow":
            command.add_argument("--interval-seconds", type=int, default=30)
    status = commands.add_parser("status")
    status.add_argument("--state-dir", default="data/wazuh_state")
    shutdown = commands.add_parser("shutdown")
    shutdown.add_argument("--state-dir", default="data/wazuh_state")
    args = parser.parse_args()
    if args.command == "status":
        print(json.dumps(LiveCollectionState(Path(args.state_dir) / "collector.json").load(), indent=2))
        return
    if args.command == "shutdown":
        path = Path(args.state_dir) / "shutdown.request"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("requested\n", encoding="utf-8")
        print("Shutdown requested; a running follow command checks this between collections.")
        return
    try:
        if args.command == "inspect-auth":
            if not 1 <= args.max_streams <= 500:
                raise ValueError("max-streams must be between 1 and 500")
            print(json.dumps(_client_from_args(args).inspect_authentication_streams(args.max_streams), indent=2))
            return
        collector = _collector_from_args(args)
        if args.command == "check":
            print(json.dumps(collector.check(), indent=2))
            return
        if args.command == "collect":
            print(json.dumps(collector.collect_once(args.page_size, args.max_events), indent=2))
            return
        stop_path = Path(args.state_dir) / "shutdown.request"
        stop_path.unlink(missing_ok=True)
        while not stop_path.exists():
            print(json.dumps(collector.collect_once(args.page_size, args.max_events), sort_keys=True))
            time.sleep(max(1, args.interval_seconds))
    except (WazuhClientError, ValueError) as error:
        parser.exit(2, f"error: {error}\n")
    except KeyboardInterrupt:
        parser.exit(130, "cancelled\n")


if __name__ == "__main__":
    main()
