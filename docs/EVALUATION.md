# Evaluation

## Executed tests

`python -m unittest discover -s tests -v` validates malformed JSON rejection, Linux and Windows mapping, logoff exclusion, prior-event-only feature counts, password spraying, and replay behavior.

The sanitized replay contains eight lines: seven supported authentication events and one logoff. The replay processed seven events and generated one structured password-spraying alert. This is a functional integration test, **not** a precision/recall or performance evaluation.

`python -m integrations.wazuh.dataset examples/wazuh_auth_alerts.jsonl --output <temporary-file> --split-dir <temporary-directory>` prepared seven events, skipped the logoff, created zero baseline candidates, and split the sanitized sample into train=4, validation=1, test=2. Nine unit tests passed on 2026-11-28. The sample deliberately contains a spraying scenario and therefore was not used for ML training.

`python -c "from model_artifacts import verify_model_artifacts; ..."` verified the synthetic and CERT bundled artifact checksums. The unit test alters a temporary artifact after manifest generation and confirms verification refuses it. Ten unit tests passed on 2026-11-28.

## Synthetic Wazuh fixture evaluation

The deterministic fixture generated 400 supported Linux SSH events: 240 reviewed-normal training events, 80 labelled validation events, and 80 labelled final-test events. It contains 20 explicitly injected off-hours/new-device events. This dataset is **synthetic** and must not be interpreted as live Wazuh or enterprise performance.

Model thresholds and final-model selection used validation only. Isolation Forest was selected because its validation F1 tied the ensemble at `0.909`; the simpler model wins that tie. The untouched synthetic final-test comparison was:

| Method | Precision | Recall | F1 | PR-AUC | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Rule baseline | 0.000 | 0.000 | 0.000 | 0.125 | 0.500 |
| Isolation Forest | 0.714 | 1.000 | 0.833 | 0.731 | 0.974 |
| MLP autoencoder | 0.714 | 1.000 | 0.833 | 0.714 | 0.971 |
| Ensemble | 0.769 | 1.000 | 0.870 | 0.743 | 0.977 |

The autoencoder reached its configured 500-iteration limit without convergence. Its result is retained for comparison but should not be treated as a production-ready choice. A measured replay using the final validation-selected Isolation Forest processed 400 synthetic events and produced 52 ML alerts in 4.350 seconds, including Python process startup and verified model loading (about 92 events/second). CPU and memory consumption were not measurable because host management queries were denied.

Thirty unit tests passed after adding synthetic training, verified inference, bounded persistent deduplication, ML replay checks, and local live-collector coverage. The live coverage uses sanitized in-memory fixtures for TLS request configuration, 401 handling without retry or secret exposure, mapping validation, exact `search_after` values, duplicates, restart recovery, late arrivals, heterogeneous authentication-stream inspection, OpenSearch 3.6 sort compatibility, HTTP 400 diagnostics, date-nanos checkpoint precision, canonical live-dashboard compatibility, transaction-journal recovery, minimal event-code retention, skip-reason counters, deterministic alert IDs, service privilege-assignment severity separation, and mixed-precision dashboard timestamps. These are automated fixture results, not authenticated Wazuh results.

`wazuh_soc.py` passed a localhost Streamlit smoke test with HTTP 200 on 2026-11-28. This verifies startup and page serving, not visual correctness or live Wazuh connectivity.

On 2026-12-22, the Phase 2 dashboard smoke test returned HTTP 200 with ignored live files present. The dashboard defaults to the live source when it exists, carries record provenance, and warns if a live selection contains another provenance. This verifies local rendering and loading code, not analyst visual review.

## Results not available

- No Wazuh-trained ML model exists, so ML precision, recall, F1, calibration, latency, throughput, memory, and CPU results are not available.
- Live index mapping, pagination, and read authorization have not been executed here because the required password was not supplied interactively. No live baseline, real-event count, or performance result is claimed.
- The reserved `wazuh_ai_assistant` wildcard role is unresolved as a least-privilege exception. Administrative endpoint attempts returned 403; no role change was attempted.
- A live `_count` request returned HTTP 200 while `GET /wazuh-events-v5*/_mapping` returned HTTP 403. This establishes that count access is insufficient for the collector preflight; no collection was attempted. The connector now prints a bounded, redacted denied-action diagnostic when OpenSearch provides one and distinguishes later HTTP 401 authentication failures from HTTP 403 authorization failures.
- On the verified `wazuh-events-v5-system-activity` stream, the pagination probe returned HTTP 400 because OpenSearch 3.6 rejects `format` in a field-sort object. The collector now omits that unsupported option, stores the returned raw `date_nanos` sort token unchanged for `search_after`, and stores the indexed timestamp separately only for the conservative overlap boundary. Live preflight has not yet been rerun after this local correction.
- Local ignored live state was inspected without emitting raw telemetry. It contains 356 unique canonical events, a nine-fractional-digit UTC checkpoint, and a two-element raw sort token (numeric date-nanos token plus event-ID token). The latest persisted batch reports 1,000 scanned, 152 accepted, 840 skipped, 8 duplicates, 0 rejected, and 16 alerts; earlier stored output accounts for the user-reported first 204 accepted events and five alerts. All 21 persisted alerts are live-unvalidated, rule-based `privileged_logon` observations with null anomaly scores; none establishes malicious activity. Skip-reason subcounts were not retained and cannot be reconstructed without revisiting raw source telemetry.

## Authenticated live collection audit — 2026-12-22

Two bounded manual collections scanned 2,000 events in total. The ignored local output contains 356 canonical events, 356 unique canonical IDs, 356 unique original-event references, and a matching 356-entry persisted deduplication set. The second collection identified eight duplicates without writing a second canonical record. No rejected event was recorded.

The checkpoint advanced from 09:56:24 UTC to 10:42:20 UTC (operator-supplied observation). The current durable checkpoint is UTC with nine fractional digits and preserves the raw two-item sort tuple: numeric date-nanos value followed by the keyword event-ID token. The event and alert files are below the 64 MiB retention limit; the configured retention period is seven days. Retention runs after a successful collection. Events arriving later than the five-minute overlap, or an interrupted process between durable event output and deduplication flush, remain documented at-least-once/late-arrival limitations.

Canonical classification totals are 328 successes, three failures, 21 privileged assignments with `unknown` authentication result, and four account changes. The 21 privilege assignments are classified as SYSTEM/service activity; three events are classified as loopback/local. The canonical storage intentionally does not retain raw `event.code`, so 4624/4625 totals are classification-derived rather than independently replayable raw-code counts; 4672 corresponds to the 21 `privileged_logon` records.

All 21 alerts are `live-unvalidated`, rule-based, medium-severity `privileged_logon` records with the trigger “observed privileged logon; analyst review required”, no MITRE technique, and a null anomaly score. Their source references are all unique. Historical live alerts do not yet include a separate alert-ID field, so uniqueness is evidenced by that one-to-one source-reference relationship. This is evidence for review, not confirmation of malicious activity.

## Phase 2 implementation state — 2026-12-22

The next collection upgrades ignored state in place without deleting existing records. Each new event is placed in an atomic one-event transaction journal before its canonical record or deterministic alerts are appended. On restart, the collector completes that journal idempotently and only then marks its event and alerts as deduplicated. This closes the prior crash window that could duplicate output after an interrupted append.

New canonical live records retain only normalized `source_event_code` in addition to existing fields; they do not retain raw XML. New collection summaries include bounded `skipped_by_reason` counters. New alerts include a deterministic `alert_id`. Historical output remains valid but cannot gain these fields retroactively.

SYSTEM/service 4672 assignments remain visible as informational `privileged_service_assignment` observations. Human privileged assignments remain medium-severity `privileged_logon` review evidence. Neither is an attack claim. Controlled Windows exercises are documented in `WINDOWS_AUTH_VALIDATION.md` and have not been performed.
- Existing synthetic results are tuned using an evaluation set and must not be treated as held-out performance.
- Existing CERT results use injected anomalies and an invalid logoff-to-failure mapping; they must not be presented as real insider-threat detection performance.
