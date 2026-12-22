# Threat model and security limitations

## Assets and trust boundaries

| Asset | Boundary | Controls |
|---|---|---|
| Wazuh/OpenSearch telemetry | Untrusted remote input over the SSH tunnel | HTTPS-only client, supplied CA, no redirects, response limits, schema validation. |
| Reader credential | Local secret runtime or interactive prompt | Never written to files, output, CLI arguments, or diagnostics. |
| Canonical live output | Sensitive local ignored data | Minimal fields, seven-day/64 MiB retention, atomic local writes. |
| Model artifacts | Trusted local release artifacts only | Manifest verification before deserialization; never load untrusted joblib/pickle. |
| Enriched alerts | Analyst evidence, not proof | Provenance labels, deterministic IDs, feedback-loop guard, no response automation. |

## Principal threats and mitigations

| Threat | Mitigation | Residual limitation |
|---|---|---|
| TLS downgrade or credential exposure | HTTPS required, CA required, proxy environment disabled, redirects refused. | The local CA file still needs protected storage. |
| Excess privilege | Reader role is index-scoped and read-only; Security APIs are not used by the collector. | `wazuh_ai_assistant` wildcard role remains documented technical debt. |
| Malformed/hostile telemetry | JSON/schema limits and bounded `defusedxml` parsing. | Unsupported events are skipped, not inferred. |
| Alert feedback loop | `integration=access-sentinel` is ignored on ingestion. | Manager localfile deployment remains operator-managed. |
| Crash duplication/loss | Per-event transaction journal, fsynced append/state, idempotent event/alert IDs, overlap and dedup. | Collection is at-least-once; events arriving after the overlap can still be missed. |
| Sensitive retention | Ignored live directories, bounded size/time retention, no raw XML storage. | Existing local filesystem ACLs are environment-owned and were not changed. |
| Misleading detections | Rule evidence and live-unvalidated provenance; no response automation or live ML. | Analyst validation remains required. |

## Explicit non-goals

No account blocking, SOAR, password collection, persistent service, scheduled task,
role change, infrastructure change, or training on unreviewed live telemetry is
performed by this repository.
