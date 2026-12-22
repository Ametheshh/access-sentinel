"""Bounded, aggregate-only verification of a Windows 4624 activity window."""

from __future__ import annotations

import argparse
import getpass
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import quote, urlparse

import requests


MAX_RESPONSE_BYTES = 1_024 * 1_024
DEFAULT_ENDPOINT = "https://127.0.0.1:19200"
DEFAULT_CA = Path.home() / "Downloads" / "indexer-ca.pem"
DEFAULT_INDEX = "wazuh-events-v5-system-activity"
DEFAULT_USER = "access_sentinel_reader"


class ValidationError(RuntimeError):
    """A display-safe validation failure."""


def _parse_time(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise argparse.ArgumentTypeError("timestamp must be ISO-8601") from error
    if parsed.tzinfo is None:
        raise argparse.ArgumentTypeError("timestamp must include a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(value: datetime) -> str:
    return value.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _nested(value: Mapping[str, Any], *parts: str) -> Any:
    current: Any = value
    for part in parts:
        if not isinstance(current, Mapping):
            return None
        current = current.get(part)
    return current


def _safe_endpoint(value: str) -> str:
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValidationError("endpoint must be an HTTPS URL without embedded credentials")
    return value.rstrip("/")


def _read_json(response: requests.Response) -> dict[str, Any]:
    declared = response.headers.get("Content-Length")
    if declared is not None:
        try:
            declared_length = int(declared)
        except ValueError as error:
            raise ValidationError("indexer returned an invalid Content-Length") from error
        if declared_length < 0 or declared_length > MAX_RESPONSE_BYTES:
            raise ValidationError("indexer response exceeds the bounded size limit")
    else:
        declared_length = None

    content = bytearray()
    try:
        for chunk in response.iter_content(chunk_size=65_536):
            content.extend(chunk)
            if len(content) > MAX_RESPONSE_BYTES:
                raise ValidationError("indexer response exceeds the bounded size limit")
    except requests.RequestException as error:
        raise ValidationError("indexer response was incomplete") from error
    finally:
        response.close()

    if declared_length is not None and len(content) != declared_length:
        raise ValidationError("indexer response length does not match Content-Length")
    try:
        document = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ValidationError("indexer returned invalid JSON") from error
    if not isinstance(document, dict):
        raise ValidationError("indexer returned an invalid JSON object")
    return document


def _validate_search(document: Mapping[str, Any], limit: int) -> tuple[int, list[Mapping[str, Any]], dict[str, int]]:
    if document.get("timed_out") is True or document.get("terminated_early") is True:
        raise ValidationError("indexer search was incomplete")
    shards = document.get("_shards")
    if not isinstance(shards, Mapping):
        raise ValidationError("indexer response has no shard status")
    try:
        shard_summary = {key: int(shards.get(key, 0)) for key in ("total", "successful", "skipped", "failed")}
    except (TypeError, ValueError) as error:
        raise ValidationError("indexer response has invalid shard status") from error
    if shard_summary["total"] < 1 or shard_summary["failed"] != 0:
        raise ValidationError("indexer search has shard failures")
    if shard_summary["successful"] + shard_summary["skipped"] < shard_summary["total"]:
        raise ValidationError("indexer search did not complete all shards")

    hits_section = document.get("hits")
    if not isinstance(hits_section, Mapping) or not isinstance(hits_section.get("hits"), list):
        raise ValidationError("indexer response does not contain search hits")
    total = hits_section.get("total")
    if not isinstance(total, Mapping) or total.get("relation") != "eq":
        raise ValidationError("indexer did not return an exact hit count")
    try:
        total_value = int(total.get("value"))
    except (TypeError, ValueError) as error:
        raise ValidationError("indexer returned an invalid hit count") from error
    hits = hits_section["hits"]
    if total_value > limit or len(hits) != total_value:
        raise ValidationError("bounded query result is truncated")
    if not all(isinstance(hit, Mapping) and isinstance(hit.get("_source"), Mapping) for hit in hits):
        raise ValidationError("indexer response contains an invalid hit")
    return total_value, hits, shard_summary


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Read-only aggregate verification for a Windows 4624 activity window.")
    parser.add_argument("--activity", required=True, type=_parse_time, help="Observed endpoint activity time in UTC")
    parser.add_argument("--agent-id", default="002")
    parser.add_argument("--endpoint", default=DEFAULT_ENDPOINT)
    parser.add_argument("--ca", type=Path, default=DEFAULT_CA)
    parser.add_argument("--index-pattern", default=DEFAULT_INDEX)
    parser.add_argument("--username", default=DEFAULT_USER)
    parser.add_argument("--receipt-before-seconds", type=int, default=300)
    parser.add_argument("--receipt-after-seconds", type=int, default=3_600)
    parser.add_argument("--event-window-seconds", type=int, default=300)
    return parser


def main() -> None:
    args = _build_parser().parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", args.agent_id):
        raise ValidationError("agent ID has an invalid format")
    if not re.fullmatch(r"[A-Za-z0-9*_.-]{1,256}", args.index_pattern):
        raise ValidationError("index pattern has an invalid format")
    if any(seconds < 0 or seconds > 86_400 for seconds in (args.receipt_before_seconds, args.receipt_after_seconds, args.event_window_seconds)):
        raise ValidationError("time windows must be between 0 and 86400 seconds")
    endpoint = _safe_endpoint(args.endpoint)
    ca_path = args.ca.expanduser()
    if not ca_path.is_file():
        raise ValidationError("CA file does not exist")

    receipt_start = args.activity - timedelta(seconds=args.receipt_before_seconds)
    receipt_end = args.activity + timedelta(seconds=args.receipt_after_seconds)
    event_start = args.activity - timedelta(seconds=args.event_window_seconds)
    event_end = args.activity + timedelta(seconds=args.event_window_seconds)
    limit = 100
    body = {
        "size": limit,
        "track_total_hits": True,
        "_source": ["@timestamp", "event.start", "event.code", "wazuh.agent.id", "data.win.eventdata.LogonType", "winlog.event_data.LogonType"],
        "query": {"bool": {"filter": [
            {"range": {"@timestamp": {"gte": _iso(receipt_start), "lt": _iso(receipt_end)}}},
            {"term": {"event.code": "4624"}},
            {"term": {"wazuh.agent.id": args.agent_id}},
        ]}},
    }

    password = getpass.getpass("Wazuh indexer password: ")
    if not password:
        raise ValidationError("password was not entered")
    session = requests.Session()
    session.trust_env = False
    try:
        try:
            response = session.post(
                f"{endpoint}/{quote(args.index_pattern, safe='*,-_')}/_search",
                json=body,
                auth=(args.username, password),
                verify=str(ca_path),
                timeout=(5, 20),
                allow_redirects=False,
                stream=True,
                headers={"Accept": "application/json", "Accept-Encoding": "identity"},
            )
        except requests.exceptions.SSLError as error:
            raise ValidationError("TLS verification failed") from error
        except requests.RequestException as error:
            raise ValidationError("indexer connection failed") from error
    finally:
        password = ""

    if response.is_redirect:
        response.close()
        raise ValidationError("indexer redirect refused")
    if response.status_code == 401:
        response.close()
        raise ValidationError("indexer authentication failed (HTTP 401)")
    if response.status_code == 403:
        response.close()
        raise ValidationError("indexer authorization failed (HTTP 403)")
    if response.status_code != 200:
        status = response.status_code
        response.close()
        raise ValidationError(f"indexer search failed (HTTP {status})")

    document = _read_json(response)
    total, hits, shards = _validate_search(document, limit)
    logon_types: dict[str, int] = {}
    event_start_present = 0
    event_start_near_activity = 0
    for hit in hits:
        source = hit["_source"]
        event_start_value = _nested(source, "event", "start")
        if isinstance(event_start_value, str):
            event_start_present += 1
            try:
                observed_start = _parse_time(event_start_value)
            except argparse.ArgumentTypeError:
                pass
            else:
                if event_start <= observed_start < event_end:
                    event_start_near_activity += 1
        logon_type = _nested(source, "data", "win", "eventdata", "LogonType")
        if logon_type is None:
            logon_type = _nested(source, "winlog", "event_data", "LogonType")
        category = str(logon_type) if logon_type not in (None, "") else "field_not_present"
        logon_types[category] = logon_types.get(category, 0) + 1

    print(json.dumps({
        "agent_id": args.agent_id,
        "event_code_counts": {"4624": total},
        "manager_receipt_window_utc": f"{_iso(receipt_start)} to {_iso(receipt_end)}",
        "event_start_window_utc": f"{_iso(event_start)} to {_iso(event_end)}",
        "shards": shards,
        "matching_4624_count": total,
        "event_start_field_present_count": event_start_present,
        "event_start_near_activity_count": event_start_near_activity,
        "logon_type_counts": logon_types,
        "logon_type_interpretation": "field_not_present means 4624 was found but the selected logon-type fields were absent",
    }, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except ValidationError as error:
        print(f"error: {error}", file=sys.stderr)
        raise SystemExit(2)
