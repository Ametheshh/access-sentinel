"""Small, defensive OpenSearch client for read-only Wazuh event collection."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence
from urllib.parse import quote, urlparse

import requests


class WazuhClientError(RuntimeError):
    """A safe-to-display client error; it never includes credentials."""

    def __init__(self, message: str, operation: str | None = None, status_code: int | None = None, required_action: str | None = None) -> None:
        super().__init__(message)
        self.operation = operation
        self.status_code = status_code
        self.required_action = required_action


class WazuhAuthenticationError(WazuhClientError):
    """The read-only indexer credential was rejected."""


class WazuhAuthorizationError(WazuhClientError):
    """The credential is valid but lacks access to the requested resource."""


@dataclass(frozen=True)
class WazuhClientConfig:
    endpoint: str
    username: str
    password: str
    ca_path: Path
    index_pattern: str = "wazuh-events-v5*"
    connect_timeout: float = 5.0
    read_timeout: float = 20.0
    retries: int = 2
    max_response_bytes: int = 8 * 1024 * 1024
    ca_sha256: str | None = None

    def __post_init__(self) -> None:
        parsed_endpoint = urlparse(self.endpoint)
        if parsed_endpoint.scheme != "https" or not parsed_endpoint.netloc or parsed_endpoint.username or parsed_endpoint.password or parsed_endpoint.query or parsed_endpoint.fragment:
            raise ValueError("Wazuh endpoint must use https")
        if not self.username or not self.password:
            raise ValueError("username and password are required")
        if not self.ca_path.is_file():
            raise ValueError("CA file does not exist")
        if not self.index_pattern or any(char.isspace() for char in self.index_pattern):
            raise ValueError("invalid index pattern")
        if self.connect_timeout <= 0 or self.read_timeout <= 0 or not 0 <= self.retries <= 5:
            raise ValueError("invalid timeout or retry configuration")
        if self.max_response_bytes < 1_024:
            raise ValueError("max_response_bytes is too small")
        if self.ca_sha256:
            actual = hashlib.sha256(self.ca_path.read_bytes()).hexdigest()
            if actual.lower() != self.ca_sha256.lower().replace(" ", ""):
                raise ValueError("CA SHA-256 checksum does not match")


class WazuhIndexerClient:
    """Read only supported Wazuh documents with explicit, bounded behaviour."""

    TRANSIENT_STATUS = {429, 502, 503, 504}
    TIMESTAMP_FIELD = "@timestamp"
    EVENT_ID_FIELD = "wazuh.event.id"
    AUTH_EVENT_CODES = ("4624", "4625", "4672")
    CURSOR_CANDIDATE_FIELDS = ("@timestamp", "wazuh.event.id", "event.id", "wazuh.agent.id", "winlog.record_id")

    def __init__(self, config: WazuhClientConfig, session: requests.Session | None = None, diagnostic: Callable[[str], None] | None = None) -> None:
        self.config = config
        self.session = session or requests.Session()
        if session is None:
            # The collector is intended for a localhost SSH tunnel. Do not
            # leak Basic authentication to a proxy inherited from the shell.
            self.session.trust_env = False
        self.base_url = config.endpoint.rstrip("/")
        self.diagnostic = diagnostic

    def _url(self, path: str) -> str:
        return f"{self.base_url}/{path.lstrip('/')}"

    def _report(self, operation: str, method: str, path: str, status: int | str, detail: str = "") -> None:
        if self.diagnostic:
            self.diagnostic(f"operation={operation} method={method} endpoint={self._url(path)} status={status}{detail}")

    @staticmethod
    def _sanitize_error_text(value: Any) -> str:
        text = " ".join(str(value).split())[:512]
        text = re.sub(r"(?i)\b(password|authorization|token)\b[^,;\s]*", r"\1=<redacted>", text)
        return re.sub(r"(?i)for user \[[^\]]+\]", "for user [redacted]", text)

    def _error_detail(self, response: requests.Response) -> tuple[str, str | None]:
        """Extract only a bounded error type and denied action from a JSON error."""
        content = bytearray()
        try:
            for chunk in response.iter_content(chunk_size=4_096):
                content.extend(chunk)
                if len(content) > 65_536:
                    break
            document = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, requests.RequestException):
            return " error_type=unavailable", None
        error = document.get("error") if isinstance(document, Mapping) else None
        if not isinstance(error, Mapping):
            return " error_type=unavailable", None
        error_type = self._sanitize_error_text(error.get("type", "unavailable"))
        reason = self._sanitize_error_text(error.get("reason", ""))
        action_match = re.search(r"(?:action|permissions? for) \[([^\]]+)\]", reason)
        action = action_match.group(1) if action_match else None
        detail = f" error_type={error_type}"
        if action:
            detail += f" required_action={action}"
        elif reason:
            unknown_field = re.search(r"unknown field \[([^\]]{1,128})\]", reason)
            no_mapping = re.search(r"No mapping found for \[([^\]]{1,128})\]", reason)
            if unknown_field:
                detail += f" reason=unknown_field:{unknown_field.group(1)}"
            elif no_mapping:
                detail += f" reason=no_mapping:{no_mapping.group(1)}"
            else:
                detail += " reason=redacted"
        return detail, action

    def _request(self, method: str, path: str, body: Mapping[str, Any] | None = None, operation: str = "request") -> dict[str, Any]:
        for attempt in range(self.config.retries + 1):
            try:
                response = self.session.request(
                    method, self._url(path), json=body, auth=(self.config.username, self.config.password),
                    verify=str(self.config.ca_path), timeout=(self.config.connect_timeout, self.config.read_timeout),
                    allow_redirects=False, stream=True, headers={"Accept": "application/json"},
                )
            except requests.exceptions.SSLError as error:
                self._report(operation, method, path, "tls-failed")
                raise WazuhClientError("TLS verification failed", operation) from error
            except requests.RequestException as error:
                if attempt < self.config.retries:
                    time.sleep(0.2 * (2**attempt))
                    continue
                self._report(operation, method, path, "connection-failed")
                raise WazuhClientError("indexer connection failed", operation) from error
            if response.status_code == 401:
                detail, action = self._error_detail(response)
                self._report(operation, method, path, 401, detail)
                response.close()
                raise WazuhAuthenticationError("indexer authentication failed (HTTP 401)", operation, 401, action)
            if response.status_code == 403:
                detail, action = self._error_detail(response)
                self._report(operation, method, path, 403, detail)
                response.close()
                raise WazuhAuthorizationError("indexer authorization failed (HTTP 403)", operation, 403, action)
            if response.status_code == 400:
                detail, action = self._error_detail(response)
                self._report(operation, method, path, 400, detail)
                response.close()
                raise WazuhClientError("indexer rejected the search request (HTTP 400)", operation, 400, action)
            self._report(operation, method, path, response.status_code)
            if response.is_redirect:
                response.close()
                raise WazuhClientError("indexer redirect refused", operation, response.status_code)
            if response.status_code in self.TRANSIENT_STATUS and attempt < self.config.retries:
                response.close()
                time.sleep(0.2 * (2**attempt))
                continue
            if not 200 <= response.status_code < 300:
                status = response.status_code
                response.close()
                raise WazuhClientError(f"indexer request failed with HTTP {status}", operation, status)
            content = bytearray()
            try:
                for chunk in response.iter_content(chunk_size=65_536):
                    content.extend(chunk)
                    if len(content) > self.config.max_response_bytes:
                        raise WazuhClientError("indexer response exceeds configured limit", operation)
                value = json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise WazuhClientError("indexer returned invalid JSON", operation) from error
            finally:
                response.close()
            if not isinstance(value, dict):
                raise WazuhClientError("indexer returned an invalid JSON object", operation)
            return value
        raise AssertionError("retry loop exhausted")

    @staticmethod
    def _field_definition(mapping: Mapping[str, Any], dotted: str) -> Mapping[str, Any] | None:
        current: Any = mapping
        for part in dotted.split("."):
            if not isinstance(current, Mapping):
                return None
            properties = current.get("properties", current)
            current = properties.get(part) if isinstance(properties, Mapping) else None
        return current if isinstance(current, Mapping) else None

    @classmethod
    def _field_type(cls, mapping: Mapping[str, Any], dotted: str) -> str | None:
        definition = cls._field_definition(mapping, dotted)
        return definition.get("type") if definition else None

    @classmethod
    def _has_doc_values(cls, mapping: Mapping[str, Any], dotted: str) -> bool | None:
        definition = cls._field_definition(mapping, dotted)
        return None if definition is None else definition.get("doc_values", True) is not False

    def verify_mapping(self) -> dict[str, str]:
        document = self.mapping_document("mapping")
        if not document:
            raise WazuhClientError("index pattern resolved to no mappings")
        timestamp_types: set[str] = set()
        event_id_types: set[str] = set()
        for index_name, value in document.items():
            if not isinstance(value, Mapping):
                raise WazuhClientError(f"invalid mapping response for index {index_name}", "mapping")
            mapping = value.get("mappings", {})
            timestamp_type = self._field_type(mapping, self.TIMESTAMP_FIELD)
            event_id_type = self._field_type(mapping, self.EVENT_ID_FIELD)
            if timestamp_type not in {"date", "date_nanos"} or not self._has_doc_values(mapping, self.TIMESTAMP_FIELD):
                raise WazuhClientError(f"{self.TIMESTAMP_FIELD} is absent or not date/date_nanos in index {index_name}", "mapping")
            if event_id_type != "keyword" or not self._has_doc_values(mapping, self.EVENT_ID_FIELD):
                raise WazuhClientError(f"{self.EVENT_ID_FIELD} is absent or not keyword in index {index_name}", "mapping")
            timestamp_types.add(timestamp_type)
            event_id_types.add(event_id_type)
        if not timestamp_types <= {"date", "date_nanos"} or not timestamp_types:
            raise WazuhClientError("@timestamp must be mapped as date or date_nanos in every target index")
        if event_id_types != {"keyword"}:
            raise WazuhClientError("wazuh.event.id must be mapped as keyword in every target index")
        return {"timestamp": ",".join(sorted(timestamp_types)), "event_id": "keyword"}

    def mapping_document(self, operation: str = "mapping-inspection") -> dict[str, Any]:
        pattern = quote(self.config.index_pattern, safe="*,-_")
        document = self._request("GET", f"{pattern}/_mapping", operation=operation)
        if not document:
            raise WazuhClientError("index pattern resolved to no mappings", operation)
        return document

    @classmethod
    def _data_stream_name(cls, index_name: str) -> str:
        match = re.fullmatch(r"\.ds-(.+)-\d{6}", index_name)
        return match.group(1) if match else index_name

    def inspect_authentication_streams(self, max_streams: int = 100) -> list[dict[str, Any]]:
        """Return only schema metadata and auth-code presence for each target stream."""
        document = self.mapping_document("mapping-inspection")
        grouped: dict[str, list[tuple[str, Mapping[str, Any]]]] = defaultdict(list)
        for index_name, value in document.items():
            if not isinstance(value, Mapping) or not isinstance(value.get("mappings"), Mapping):
                raise WazuhClientError(f"invalid mapping response for index {index_name}", "mapping-inspection")
            grouped[self._data_stream_name(str(index_name))].append((str(index_name), value["mappings"]))
        if len(grouped) > max_streams:
            raise WazuhClientError("too many data streams for bounded authentication inspection", "mapping-inspection")
        report: list[dict[str, Any]] = []
        for stream, mappings in sorted(grouped.items()):
            field_types: dict[str, list[str | None]] = {}
            doc_values: dict[str, list[bool | None]] = {}
            for field in ("event.code", *self.CURSOR_CANDIDATE_FIELDS):
                field_types[field] = sorted({self._field_type(mapping, field) for _, mapping in mappings}, key=lambda value: "" if value is None else value)
                doc_values[field] = sorted({self._has_doc_values(mapping, field) for _, mapping in mappings}, key=lambda value: "" if value is None else str(value))
            body = {
                "size": 0,
                "track_total_hits": False,
                "query": {"terms": {"event.code": list(self.AUTH_EVENT_CODES)}},
                "aggs": {"auth_codes": {"terms": {"field": "event.code", "size": len(self.AUTH_EVENT_CODES)}}},
            }
            target = quote(stream, safe="*,-_")
            result = self._request("POST", f"{target}/_search", body, operation="auth-stream-discovery")
            aggregations = result.get("aggregations")
            codes = []
            if isinstance(aggregations, Mapping) and isinstance(aggregations.get("auth_codes"), Mapping):
                buckets = aggregations["auth_codes"].get("buckets", [])
                if isinstance(buckets, list):
                    codes = sorted(str(bucket.get("key")) for bucket in buckets if isinstance(bucket, Mapping) and str(bucket.get("key")) in self.AUTH_EVENT_CODES)
            report.append({
                "data_stream": stream,
                "backing_indices": sorted(index for index, _ in mappings),
                "field_types": field_types,
                "doc_values": doc_values,
                "authentication_event_codes": codes,
            })
        return report

    def _search_body(self, page_size: int, lower_bound: str | None, search_after: Sequence[Any] | None) -> dict[str, Any]:
        body: dict[str, Any] = {
            "size": page_size,
            "track_total_hits": False,
            "_source": True,
            "sort": [
                # OpenSearch 3.6 rejects `format` in field-sort objects. The
                # returned raw sort value is retained verbatim instead.
                {self.TIMESTAMP_FIELD: {"order": "asc"}},
                {self.EVENT_ID_FIELD: {"order": "asc"}},
            ],
            "query": {"match_all": {}},
        }
        if lower_bound:
            body["query"] = {"range": {self.TIMESTAMP_FIELD: {"gte": lower_bound}}}
        if search_after is not None:
            body["search_after"] = list(search_after)
        return body

    def search_page(self, page_size: int, lower_bound: str | None = None, search_after: Sequence[Any] | None = None, operation: str = "search") -> list[dict[str, Any]]:
        if not 1 <= page_size <= 1_000:
            raise ValueError("page_size must be between 1 and 1000")
        pattern = quote(self.config.index_pattern, safe="*,-_")
        document = self._request("POST", f"{pattern}/_search", self._search_body(page_size, lower_bound, search_after), operation)
        hits = document.get("hits", {}).get("hits") if isinstance(document.get("hits"), Mapping) else None
        if not isinstance(hits, list):
            raise WazuhClientError("search response does not contain hits.hits")
        validated: list[dict[str, Any]] = []
        for hit in hits:
            if not isinstance(hit, Mapping) or not isinstance(hit.get("_source"), Mapping) or not isinstance(hit.get("sort"), list):
                raise WazuhClientError("search hit is missing _source or stable sort values")
            validated.append({"source": dict(hit["_source"]), "sort": list(hit["sort"]), "index": str(hit.get("_index", "")), "id": str(hit.get("_id", ""))})
        return validated

    def verify_pagination(self) -> None:
        """Probe the exact sort/search_after form before any collection."""
        page = self.search_page(1, operation="pagination-probe")
        if page:
            self.search_page(1, search_after=page[-1]["sort"], operation="pagination-cursor-probe")

    def iter_pages(self, page_size: int, lower_bound: str | None = None) -> Iterator[list[dict[str, Any]]]:
        search_after: list[Any] | None = None
        while True:
            page = self.search_page(page_size, lower_bound, search_after)
            if not page:
                return
            yield page
            next_sort = page[-1]["sort"]
            if search_after == next_sort:
                raise WazuhClientError("search_after cursor did not advance")
            search_after = next_sort
            if len(page) < page_size:
                return
