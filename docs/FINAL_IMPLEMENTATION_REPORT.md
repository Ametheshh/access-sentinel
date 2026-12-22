# Final implementation report

Date: 2026-12-23

## Completion status

| Phase | Status | Result |
|---|---|---|
| 1. Ingestion reliability | COMPLETED | Fsynced atomic state writes, per-event transaction journal, idempotent event/alert writes, restart recovery, normalized event-code retention, and bounded skip counters implemented and fixture-tested. |
| 2. Detection engineering | COMPLETED | Rule catalogue added; SYSTEM/service 4672 remains visible as informational evidence, human 4672 remains medium review evidence; deterministic fixtures cover behaviour. |
| 3. Machine learning audit | COMPLETED | Existing separation/provenance and artifact safeguards reviewed; known upstream leakage and model limitations remain documented. No live-data training occurred. |
| 4. SOC dashboard | COMPLETED | Canonical live-wrapper loading and provenance-aware source selection implemented. Loopback smoke test returned HTTP 200; manual analyst review confirmed live telemetry renders correctly. |
| 5. Security and QA | COMPLETED | TLS/credential/RBAC/input/state handling reviewed; 30 automated tests, compilation, and diff checks passed. Dependency vulnerability scanning is NOT TESTED because no package download/audit was authorized. |
| 6. Documentation | COMPLETED | README installation notes, architecture/progress, threat model, rule catalogue, runbook, controlled exercises, demo/interview/portfolio material, evaluation, and this report updated. |

## Evidence separation

### Automated fixture evidence

- `python -m unittest discover -s tests -v`: **30 passed**.
- Covers TLS configuration, auth/authorization errors, mapping and pagination checks, malformed XML, Windows event normalization, heterogeneous mappings, raw date-nanos cursors, interrupted write recovery, late arrivals, deduplication, alert IDs, service-account privilege handling, and dashboard-wrapper parsing.
- Sanitized detection fixtures verify password-spray behavior, logoff exclusion, and retained informational SYSTEM/service privilege-assignment evidence. Fixture results are not live detection performance.
- `python -m py_compile ...`: passed for changed Wazuh modules, dashboard, and tests.
- `git diff --check`: passed.
- Local Streamlit smoke test for `wazuh_soc.py`: HTTP 200; manual analyst review confirmed live telemetry rendering.

### Authenticated live evidence supplied by the operator

- The operator reported four bounded collections scanning 4,000 documents. The
  collector intentionally retains only latest-run counters, so this cumulative
  scan total cannot be reconstructed from durable state alone.
- Local ignored storage independently verifies 362 unique canonical event IDs,
  24 persisted live-unvalidated rule observations, and no in-flight transaction.
  Twenty-one historical alerts predate stable alert IDs; the three newer stable
  alert IDs are unique.
- Pagination and nanosecond checkpoint advancement succeeded. The final stored
  run summary was 1,000 seen, 0 accepted, 8 duplicates, 992 unsupported, 0
  rejected, and 0 new alerts.

### Controlled Windows exercise evidence

- The endpoint-side workstation-unlock exercise at `2026-12-22T19:18:12Z` recorded five Windows Security `4624` events: logon type 7 (2), type 11 (2), and type 5 (1).
- The authenticated, CA-verified bounded Wazuh query found seven `4624` events for agent 002. It reported zero failed shards and six `event.start` timestamps near the controlled unlock activity. The selected logon-type fields were absent; this is distinct from absence of authentication events.
- One-to-one correlation is **NOT TESTED**: aggregate-only output cannot associate the seven Wazuh records with the five endpoint records without identities or raw event data. Isolated in-memory normalization and rule replay for those seven records are also **NOT TESTED**, because the bounded result intentionally omitted the input fields needed by the normalizer and no supplemental credentialed raw-document query was required.
- The earlier controlled successful-logon collection remains **NOT VERIFIED**: its bounded scan was behind the exercise window, accepted no new canonical record, and did not encode event codes for duplicates.

These live observations are not ML validation and do not establish that any alert was malicious.

## Changed files

| Area | Reason |
|---|---|
| `integrations/wazuh/state.py` | Durable fsynced atomic state/dedup writes and transaction journal support. |
| `integrations/wazuh/live.py` | Recoverable event commits, event-code retention, skip counters, deterministic alert IDs, and idempotent storage. |
| `integrations/wazuh/schema.py`, `adapter.py` | Retain normalized source event code without retaining raw XML. |
| `integrations/wazuh/detections.py` | Preserve SYSTEM/service 4672 visibility at informational severity. |
| `wazuh_soc.py` | Live provenance selection, canonical wrapper loading, and provenance mismatch warning. |
| `integrations/wazuh/dashboard.py` | UTC-safe mixed-precision timestamp display and clear event/outcome categories. |
| `scripts/verify_windows_unlock.py` | Standalone CA-verified, aggregate-only 4624 verifier; it does not open or modify collector state. |
| `tests/test_wazuh_integration.py` | Regression coverage for Phase 2 reliability and detection changes. |
| `README.md`, `docs/*.md` | Installation, threat model, rule catalogue, evaluation, controlled exercises, and delivery material. |

## Security defects fixed

1. Local state temporary files were atomically replaced without an explicit fsync; state and dedup writes now fsync before replacement.
2. A crash after event output but before deduplication could duplicate output; a one-event journal now recovers output idempotently.
3. New live records lacked an auditable normalized event code, skip-reason counters, and alert IDs; all are now retained minimally for future records.
4. The SOC view skipped canonical live wrappers before deserialization; it now loads them and labels provenance.
5. SYSTEM/service 4672 observations were indistinguishable from human privilege assignments in severity; they now remain visible as informational observations.

## Remaining vulnerabilities and limitations

- The upstream synthetic/CERT pipeline has documented leakage and CERT logoff-labeling limitations; it was preserved for compatibility, not represented as live performance.
- `joblib`/pickle artifacts remain executable code if an attacker can modify trusted artifacts and their manifest.
- Live collection is at-least-once. The overlap/dedup design avoids silent loss but can replay events after a crash. Events arriving after the configured overlap can still be missed.
- Historical ignored live records cannot gain event codes, skip reasons, or alert IDs retroactively.
- The reserved `wazuh_ai_assistant` wildcard role remains documented least-privilege technical debt; it was not changed.
- No dependency vulnerability scan, live-model training, or live ML performance evaluation was performed.
- Live ML performance is **NOT TESTED**. The synthetic Wazuh model is intentionally separate and was not applied to live-unvalidated telemetry.
- The collector checkpoint was approximately 8h 34m behind the unlock activity during the capped 1,000-event scan. This historical backlog explains why that scan could not validate the activity; the read-only targeted query establishes Wazuh arrival but not per-event correlation.
- The failed-logon and privilege-assignment controlled exercises are **NOT TESTED**.

## Final startup and demonstration commands

Run demonstrations only from a secure local terminal. Replay uses sanitized fixtures;
the SOC view labels live data as live-unvalidated.

```powershell
python -m unittest discover -s tests -v
python -m integrations.wazuh.replay examples/wazuh_auth_alerts.jsonl --output data/access_sentinel_replay.jsonl
streamlit run wazuh_soc.py --server.address 127.0.0.1 --server.port 8511
streamlit run app.py
```

`WINDOWS_AUTH_VALIDATION.md` separates endpoint, Wazuh, and Access Sentinel evidence. It does not treat aggregate Wazuh arrival as canonical-normalization or detection proof.

## Explicitly not done

No passwords, roles, infrastructure, TLS settings, scheduled tasks, persistent services, models, datasets, existing live state, commits, or pushes were changed.
