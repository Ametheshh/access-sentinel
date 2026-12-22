import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pandas as pd

from integrations.wazuh.adapter import WazuhAuthAdapter
from integrations.wazuh.client import WazuhAuthenticationError, WazuhAuthorizationError, WazuhClientConfig, WazuhIndexerClient
from integrations.wazuh.dashboard import prepare_display_events
from integrations.wazuh.detections import AuthenticationDetections
from integrations.wazuh.dataset import DATASET_COLUMNS, build_rows, load_known_normal_ids, load_labels, read_events, split_rows_by_time, write_csv, write_time_splits
from integrations.wazuh.features import StatefulFeatureBuilder
from integrations.wazuh.ml import WazuhInferenceEngine, train
from integrations.wazuh.replay import replay
from integrations.wazuh.schema import EventValidationError
from integrations.wazuh.live import LiveCollector, _resolve_connection_args, parse_stored_live_event
from model_artifacts import ModelArtifactError, update_manifest, verify_model_artifacts
from scripts.generate_wazuh_lab_fixture import generate


ROOT = Path(__file__).resolve().parents[1]


class WazuhIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.adapter = WazuhAuthAdapter()
        self.samples = [json.loads(line) for line in (ROOT / "examples" / "wazuh_auth_alerts.jsonl").read_text(encoding="utf-8").splitlines()]

    def test_linux_failure_is_normalized(self):
        event = self.adapter.adapt(self.samples[0])
        self.assertEqual(event.authentication_result, "failure")
        self.assertEqual(event.user_id, "alice")
        self.assertEqual(event.field_states["source_ip"], "observed")
        self.assertEqual(event.source_country, "unknown")

    def test_windows_event_id_is_normalized(self):
        event = self.adapter.adapt(self.samples[6])
        self.assertEqual(event.authentication_result, "failure")
        self.assertEqual(event.operating_system, "Windows")
        self.assertEqual(event.authentication_method, "3")

    def test_ecs_windows_events_keep_actor_target_and_do_not_double_count_4672(self):
        common = {"@timestamp": "2026-12-22T10:00:00.123456Z", "wazuh": {"event": {"id": "evt-1"}, "agent": {"name": "Windows-Host", "id": "002"}}, "host": {"name": "Windows-Host"}, "source": {"ip": "203.0.113.2"}, "user": {"name": "DOMAIN\\admin", "target": {"name": "alice"}}}
        success = self.adapter.adapt({**common, "event": {"code": "4624", "start": "2026-12-22T10:00:00.123456Z"}})
        failure = self.adapter.adapt({**common, "event": {"code": "4625", "start": "2026-12-22T10:01:00Z"}, "wazuh": {"event": {"id": "evt-2"}}})
        privilege = self.adapter.adapt({**common, "event": {"code": "4672", "start": "2026-12-22T10:02:00Z"}, "wazuh": {"event": {"id": "evt-3"}}})
        self.assertEqual((success.authentication_result, failure.authentication_result), ("success", "failure"))
        self.assertEqual((success.actor_user_id, success.target_user_id), ("DOMAIN\\admin", "alice"))
        self.assertEqual(privilege.authentication_result, "unknown")
        self.assertEqual(privilege.event_type, "privileged_logon")

    def test_xml_missing_fields_service_and_loopback_are_safe(self):
        xml = "<Event><System><EventID>4624</EventID><Computer>host</Computer></System><EventData><Data Name=\"TargetUserName\">SYSTEM</Data><Data Name=\"IpAddress\">127.0.0.1</Data></EventData></Event>"
        event = self.adapter.adapt({"@timestamp": "2026-12-22T10:00:00Z", "event": {"original": xml, "id": "xml-1"}})
        self.assertEqual((event.activity_class, event.source_scope), ("system_or_service", "loopback"))
        self.assertEqual(event.authentication_result, "success")
        with self.assertRaises(EventValidationError):
            self.adapter.adapt({"@timestamp": "2026-12-22T10:00:00Z", "event": {"original": "<Event>"}})

    def test_logoff_is_not_a_failed_login(self):
        self.assertIsNone(self.adapter.adapt(self.samples[7]))

    def test_dashboard_preserves_mixed_precision_timestamps_and_labels_events(self):
        events = pd.DataFrame([
            {"timestamp": "2026-12-22T10:00:00Z", "authentication_result": "success", "event_type": "ecs_authentication"},
            {"timestamp": "2026-12-22T10:00:00.123456789Z", "authentication_result": "success", "event_type": "windows_logon"},
            {"timestamp": "2026-12-22T10:01:00Z", "authentication_result": "unknown", "event_type": "privileged_logon"},
        ])

        display = prepare_display_events(events)

        self.assertEqual(int(display["event_time"].notna().sum()), 3)
        self.assertEqual(display["outcome_category"].tolist(), ["Success", "Success", "Other observed event"])
        self.assertEqual(display["event_category"].tolist(), ["ECS authentication", "Windows authentication", "Privilege assignment"])

    def test_malformed_json_is_rejected(self):
        with self.assertRaises(EventValidationError):
            self.adapter.parse_line("not-json")

    def test_password_spray_requires_distinct_users(self):
        detector = AuthenticationDetections()
        findings = []
        for sample in self.samples[:5]:
            findings.extend(detector.evaluate(self.adapter.adapt(sample)))
        self.assertEqual(findings[-1]["mitre"], "T1110.003")

    def test_features_use_prior_events_only(self):
        builder = StatefulFeatureBuilder()
        first = builder.transform(self.adapter.adapt(self.samples[0]))
        second = builder.transform(self.adapter.adapt(self.samples[5]))
        self.assertEqual(first["login_count_1h_before_event"], 0.0)
        self.assertEqual(second["login_count_1h_before_event"], 1.0)

    def test_replay_emits_alert_and_ignores_logoff(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "alerts.jsonl"
            processed, alert_count = replay(ROOT / "examples" / "wazuh_auth_alerts.jsonl", output)
            records = [json.loads(line) for line in output.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(processed, 7)
        self.assertGreaterEqual(alert_count, 1)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["detection_name"], "password_spraying")
        self.assertEqual(records[0]["mitre_techniques"], ["T1110.003"])

    def test_dataset_is_minimal_deduplicated_and_causal(self):
        source = (ROOT / "examples" / "wazuh_auth_alerts.jsonl").read_text(encoding="utf-8").splitlines()
        events, summary = read_events([source[0], source[0], *source[1:]])
        rows = build_rows(events, {events[0].event_id})
        self.assertEqual(summary.accepted, 7)
        self.assertEqual(summary.duplicates, 1)
        self.assertEqual(summary.skipped, 1)
        self.assertEqual(tuple(rows[0]), DATASET_COLUMNS)
        self.assertEqual(rows[0]["baseline_candidate"], 1)
        self.assertEqual(rows[-2]["login_count_1h_before_event"], 1.0)
        self.assertNotIn("source_ip", rows[0])
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "dataset.csv"
            write_csv(rows, output)
            self.assertEqual(output.read_text(encoding="utf-8").splitlines()[0].split(","), list(DATASET_COLUMNS))

    def test_temporal_split_preserves_order_and_timestamp_groups(self):
        source = (ROOT / "examples" / "wazuh_auth_alerts.jsonl").read_text(encoding="utf-8").splitlines()
        events, _ = read_events(source)
        rows = build_rows(events)
        train, validation, test = split_rows_by_time(rows)
        self.assertEqual((len(train), len(validation), len(test)), (4, 1, 2))
        self.assertLess(train[-1]["timestamp"], validation[0]["timestamp"])
        self.assertLess(validation[-1]["timestamp"], test[0]["timestamp"])
        with tempfile.TemporaryDirectory() as directory:
            sizes = write_time_splits(rows, Path(directory))
            self.assertEqual(sizes, (4, 1, 2))

    def test_manifest_detects_artifact_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            model_dir = Path(directory)
            for name in ("isolation_forest.pkl", "autoencoder.keras", "pipeline.pkl", "thresholds.pkl"):
                (model_dir / name).write_bytes(name.encode("utf-8"))
            update_manifest(model_dir, "synthetic")
            verify_model_artifacts(model_dir, "synthetic")
            (model_dir / "pipeline.pkl").write_bytes(b"changed")
            with self.assertRaises(ModelArtifactError):
                verify_model_artifacts(model_dir, "synthetic")

    def test_synthetic_wazuh_ml_pipeline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            events_path, labels_path, normal_ids_path = generate(root / "fixture")
            events, summary = read_events(events_path.read_text(encoding="utf-8").splitlines())
            self.assertEqual((summary.accepted, summary.rejected, summary.skipped), (400, 0, 0))
            rows = build_rows(events, load_known_normal_ids(normal_ids_path), load_labels(labels_path))
            train_rows, validation_rows, test_rows = split_rows_by_time(rows)
            self.assertEqual((len(train_rows), len(validation_rows), len(test_rows)), (240, 80, 80))
            self.assertTrue(all(row["baseline_candidate"] == 1 for row in train_rows))
            splits = root / "splits"
            for name, split_rows in (("train.csv", train_rows), ("validation.csv", validation_rows), ("test.csv", test_rows)):
                write_csv(split_rows, splits / name)
            metadata = train(splits / "train.csv", splits / "validation.csv", splits / "test.csv", root / "models")
            self.assertIn(metadata["selected_by_validation_f1"], {"rule_based", "isolation_forest", "autoencoder", "ensemble"})
            engine = WazuhInferenceEngine(root / "models")
            features = {name: float(test_rows[-1][name]) for name in engine.preprocessor["feature_columns"]}
            output = engine.score(features)
            self.assertIn("top_reconstruction_features", output)
            self.assertTrue((root / "models" / "manifest.json").is_file())
            alerts_path = root / "alerts.jsonl"
            state_path = root / "state.json"
            processed, alerts = replay(events_path, alerts_path, root / "models", state_path)
            self.assertEqual(processed, 400)
            self.assertGreater(alerts, 0)
            replayed = [json.loads(line) for line in alerts_path.read_text(encoding="utf-8").splitlines()]
            self.assertTrue(any(record["alert_type"] == "ml" for record in replayed))
            processed_again, alerts_again = replay(events_path, alerts_path, root / "models", state_path)
            self.assertEqual((processed_again, alerts_again), (0, 0))


class _Response:
    def __init__(self, status, value=None):
        self.status_code, self.value = status, value if value is not None else {}
        self.is_redirect = 300 <= status < 400

    def iter_content(self, chunk_size):
        yield json.dumps(self.value).encode("utf-8")

    def close(self):
        pass


class _Session:
    def __init__(self, responses):
        self.responses, self.calls = list(responses), []

    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
        return self.responses.pop(0)


class _LiveClient:
    def __init__(self, pages):
        self.pages, self.bounds = pages, []

    def iter_pages(self, page_size, lower_bound):
        self.bounds.append(lower_bound)
        yield from self.pages

    def verify_mapping(self):
        return {"timestamp": "date_nanos", "event_id": "keyword"}

    def verify_pagination(self):
        return None


class WazuhLiveIntegrationTests(unittest.TestCase):
    def _config(self, directory):
        ca = Path(directory) / "ca.pem"
        ca.write_text("test CA", encoding="utf-8")
        return WazuhClientConfig("https://127.0.0.1:19200", "reader", "not-a-real-secret", ca, retries=2)

    def test_tls_config_and_auth_failure_do_not_retry_or_expose_secret(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            session = _Session([_Response(401)])
            client = WazuhIndexerClient(config, session)
            with self.assertRaises(WazuhAuthenticationError) as raised:
                client.search_page(1)
            self.assertNotIn(config.password, str(raised.exception))
            self.assertEqual(len(session.calls), 1)
            request = session.calls[0][1]
            self.assertEqual(request["verify"], str(config.ca_path))
            self.assertFalse(request["allow_redirects"])
        with self.assertRaises(ValueError):
            WazuhClientConfig("http://127.0.0.1", "reader", "x", Path("missing"))

    def test_search_after_preserves_exact_sort_values(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            hit = {"_source": {"event": {"id": "one"}}, "sort": ["2026-12-22T00:00:00.123456789Z", "one"]}
            session = _Session([_Response(200, {"hits": {"hits": [hit]}})])
            client = WazuhIndexerClient(config, session)
            page = client.search_page(1, search_after=hit["sort"])
            self.assertEqual(page[0]["sort"], hit["sort"])
            self.assertEqual(session.calls[0][1]["json"]["search_after"], hit["sort"])

    def test_date_nanos_sort_omits_unsupported_format_and_keeps_raw_cursor(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            client = WazuhIndexerClient(config, _Session([]))
            body = client._search_body(1, None, [1734868800123456789, "event-1"])
            self.assertEqual(body["sort"][0], {"@timestamp": {"order": "asc"}})
            self.assertNotIn("format", body["sort"][0]["@timestamp"])
            self.assertEqual(body["search_after"], [1734868800123456789, "event-1"])

    def test_bad_request_diagnostic_redacts_reason_but_identifies_sort_cause(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            messages = []
            error = {"error": {"type": "x_content_parse_exception", "reason": "[1:10] [field_sort] unknown field [format]"}}
            client = WazuhIndexerClient(config, _Session([_Response(400, error)]), messages.append)
            with self.assertRaisesRegex(Exception, "HTTP 400"):
                client.search_page(1)
            self.assertIn("error_type=x_content_parse_exception", messages[0])
            self.assertIn("reason=unknown_field:format", messages[0])

    def test_required_mapping_is_verified_before_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            mapping = {"wazuh-events-v5-2026.12.22": {"mappings": {"properties": {"@timestamp": {"type": "date_nanos"}, "wazuh": {"properties": {"event": {"properties": {"id": {"type": "keyword"}}}}}}}}}
            session = _Session([_Response(200, mapping)])
            self.assertEqual(WazuhIndexerClient(config, session).verify_mapping(), {"timestamp": "date_nanos", "event_id": "keyword"})

    def test_transient_request_is_bounded_and_retried(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            hit = {"_source": {"event": {"id": "one"}}, "sort": ["2026-12-22T00:00:00Z", "one"]}
            session = _Session([_Response(503), _Response(200, {"hits": {"hits": [hit]}})])
            client = WazuhIndexerClient(config, session)
            self.assertEqual(len(client.search_page(1)), 1)
            self.assertEqual(len(session.calls), 2)

    def test_authorization_is_distinct_and_diagnostics_identify_request(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            messages = []
            error = {"error": {"type": "security_exception", "reason": "no permissions for [indices:admin/mappings/get] and User [private-user]"}}
            client = WazuhIndexerClient(config, _Session([_Response(403, error)]), messages.append)
            with self.assertRaises(WazuhAuthorizationError) as raised:
                client.search_page(1)
            self.assertEqual((raised.exception.operation, raised.exception.status_code, raised.exception.required_action), ("search", 403, "indices:admin/mappings/get"))
            self.assertIn("operation=search method=POST", messages[0])
            self.assertIn("status=403", messages[0])
            self.assertIn("required_action=indices:admin/mappings/get", messages[0])
            self.assertNotIn("private-user", messages[0])

    def test_cli_environment_default_precedence_is_explicit(self):
        args = type("Args", (), {"endpoint": "https://cli.example", "username": None, "ca": None, "ca_sha256": None, "index_pattern": None})()
        with patch.dict("os.environ", {"WAZUH_INDEXER_URL": "https://environment.example", "WAZUH_INDEXER_USERNAME": "environment-reader"}, clear=True):
            values = _resolve_connection_args(args)
        self.assertEqual((values["endpoint"], values["endpoint_source"]), ("https://cli.example", "cli"))
        self.assertEqual((values["username"], values["username_source"]), ("environment-reader", "environment:WAZUH_INDEXER_USERNAME"))
        self.assertEqual((values["index_pattern"], values["index_pattern_source"]), ("wazuh-events-v5*", "default"))

    def test_mapping_rejects_any_index_missing_a_cursor_field(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            mapping = {
                "wazuh-events-v5-good": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "wazuh": {"properties": {"event": {"properties": {"id": {"type": "keyword"}}}}}}}},
                "wazuh-events-v5-bad": {"mappings": {"properties": {"@timestamp": {"type": "date"}}}},
            }
            with self.assertRaisesRegex(Exception, "wazuh.event.id is absent"):
                WazuhIndexerClient(config, _Session([_Response(200, mapping)])).verify_mapping()

    def test_authentication_stream_inspection_reports_heterogeneous_schema_without_skipping(self):
        with tempfile.TemporaryDirectory() as directory:
            config = self._config(directory)
            mappings = {
                ".ds-wazuh-events-v5-access-management-000001": {"mappings": {"properties": {"@timestamp": {"type": "date"}, "event": {"properties": {"code": {"type": "keyword"}}}}}},
                ".ds-wazuh-events-v5-windows-000001": {"mappings": {"properties": {"@timestamp": {"type": "date_nanos"}, "event": {"properties": {"code": {"type": "keyword"}, "id": {"type": "keyword"}}}}}},
            }
            empty = {"aggregations": {"auth_codes": {"buckets": []}}}
            windows = {"aggregations": {"auth_codes": {"buckets": [{"key": "4624"}, {"key": "4625"}, {"key": "4672"}]}}}
            report = WazuhIndexerClient(config, _Session([_Response(200, mappings), _Response(200, empty), _Response(200, windows)])).inspect_authentication_streams()
            self.assertEqual([row["data_stream"] for row in report], ["wazuh-events-v5-access-management", "wazuh-events-v5-windows"])
            self.assertEqual(report[1]["authentication_event_codes"], ["4624", "4625", "4672"])
            self.assertEqual(report[1]["field_types"]["event.id"], ["keyword"])

    @staticmethod
    def _hit(event_id, timestamp, code="4624"):
        return {"source": {"@timestamp": timestamp, "event": {"code": code, "id": event_id}, "wazuh": {"event": {"id": event_id}, "agent": {"name": "Windows-Host", "id": "002"}}, "user": {"target": {"name": "alice"}}, "source": {"ip": "198.51.100.5"}, "host": {"name": "Windows-Host"}}, "sort": [timestamp, event_id]}

    def test_pagination_duplicates_restart_recovery_and_late_arrival(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second, late = self._hit("one", "2026-12-22T00:00:00.123456789Z"), self._hit("two", "2026-12-22T00:01:00.123456789Z"), self._hit("late", "2026-12-22T00:00:30.123456789Z", "4625")
            collector = LiveCollector(_LiveClient([[first, second]]), root / "live", root / "state", overlap_seconds=300)
            self.assertEqual(collector.collect_once(page_size=2, max_events=2)["accepted"], 2)
            resumed_client = _LiveClient([[first, late, second]])
            resumed = LiveCollector(resumed_client, root / "live", root / "state", overlap_seconds=300)
            result = resumed.collect_once(page_size=3, max_events=3)
            self.assertEqual((result["accepted"], result["duplicates"]), (1, 2))
            self.assertEqual(resumed_client.bounds[0], "2026-12-21T23:56:00.123456Z")
            state = json.loads((root / "state" / "collector.json").read_text(encoding="utf-8"))
            self.assertEqual(state["checkpoint"]["sort"], second["sort"])
            records = (root / "live" / "events.jsonl").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(records), 3)

    def test_date_nanos_sort_token_is_checkpointed_without_string_conversion(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hit = self._hit("one", "2026-12-22T00:00:00.123456789Z")
            hit["sort"] = [1797897600123456789, "one"]
            collector = LiveCollector(_LiveClient([[hit]]), root / "live", root / "state")
            self.assertEqual(collector.collect_once(page_size=1, max_events=1)["accepted"], 1)
            checkpoint = json.loads((root / "state" / "collector.json").read_text(encoding="utf-8"))["checkpoint"]
            self.assertEqual(checkpoint["sort"], [1797897600123456789, "one"])
            self.assertEqual(checkpoint["timestamp"], "2026-12-22T00:00:00.123456789Z")

    def test_stored_live_event_is_dashboard_compatible(self):
        sample = self._hit("one", "2026-12-22T00:00:00Z")["source"]
        event = WazuhAuthAdapter().adapt(sample)
        restored = parse_stored_live_event({"integration": "access-sentinel", "provenance": "live-unvalidated", "canonical_event": event.as_dict()})
        self.assertEqual((restored.event_id, restored.timestamp), (event.event_id, event.timestamp))

    def test_live_records_preserve_event_code_and_skip_reason_without_raw_event(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            supported = self._hit("one", "2026-12-22T00:00:00Z", "4625")
            skipped = {"source": {"integration": "access-sentinel", "@timestamp": "2026-12-22T00:01:00Z"}, "sort": ["2026-12-22T00:01:00Z", "skip"]}
            result = LiveCollector(_LiveClient([[supported, skipped]]), root / "live", root / "state").collect_once(page_size=2, max_events=2)
            stored = json.loads((root / "live" / "events.jsonl").read_text(encoding="utf-8"))
            self.assertEqual((stored["source_event_code"], stored["canonical_event"]["source_event_code"]), ("4625", "4625"))
            self.assertEqual(result["skipped_by_reason"], {"feedback_loop": 1})

    def test_interrupted_event_write_recovers_once_with_stable_alert_id(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            hit = self._hit("priv", "2026-12-22T00:00:00Z", "4672")
            collector = LiveCollector(_LiveClient([[hit]]), root / "live", root / "state")
            append = collector._append_unique

            def interrupted(path, record, key):
                result = append(path, record, key)
                if path == collector.events_path:
                    raise RuntimeError("simulated interruption")
                return result

            collector._append_unique = interrupted
            with self.assertRaisesRegex(RuntimeError, "simulated interruption"):
                collector.collect_once(page_size=1, max_events=1)
            recovered = LiveCollector(_LiveClient([[]]), root / "live", root / "state")
            recovered.collect_once(page_size=1, max_events=1)
            events = (root / "live" / "events.jsonl").read_text(encoding="utf-8").splitlines()
            alerts = [json.loads(line) for line in (root / "live" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()]
            state = json.loads((root / "state" / "collector.json").read_text(encoding="utf-8"))
            self.assertEqual((len(events), len(alerts), len({alert["alert_id"] for alert in alerts}), state["inflight"]), (1, 1, 1, None))

    def test_service_privilege_assignments_are_visible_at_info_severity(self):
        service = self._hit("service-priv", "2026-12-22T00:00:00Z", "4672")["source"]
        service["user"] = {"target": {"name": "SYSTEM"}}
        human = self._hit("human-priv", "2026-12-22T00:01:00Z", "4672")["source"]
        service_finding = AuthenticationDetections().evaluate(WazuhAuthAdapter().adapt(service))[0]
        human_finding = AuthenticationDetections().evaluate(WazuhAuthAdapter().adapt(human))[0]
        self.assertEqual((service_finding["name"], service_finding["severity"]), ("privileged_service_assignment", "info"))
        self.assertEqual((human_finding["name"], human_finding["severity"]), ("privileged_logon", "medium"))


if __name__ == "__main__":
    unittest.main()
