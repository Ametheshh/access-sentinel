# Architecture and integration boundary

Status: **lab collection operational; Phase 2 reliability implemented**. Two user-operated bounded authenticated collections succeeded; controlled Windows exercises and live-model validation remain unexecuted.

```mermaid
flowchart LR
  A[Linux SSH/PAM or Windows Security event] --> B[Wazuh agent / manager]
  B --> C[OpenSearch HTTPS reader]
  C --> D[Access Sentinel Wazuh adapter]
  D --> E[Canonical event validation]
  E --> F[Causal stateful features]
  F --> G[Evidence-based detections]
  G --> H[Live-unvalidated JSONL]
  H --> I[Optional Wazuh localfile ingestion]
  I --> J[Wazuh dashboard / analyst]
```

```mermaid
sequenceDiagram
  participant W as Wazuh alert JSON
  participant A as Adapter
  participant S as Stateful features
  participant D as Detection rules
  participant O as JSONL output
  W->>A: parse and validate
  A->>A: drop logoff, malformed, and self-generated events
  A->>S: canonical authentication event
  S->>S: calculate using prior events only
  S->>D: event plus context
  D->>O: evidence-based finding, if present
```

## What is in the critical path

| Component | Status | Role |
|---|---|---|
| Wazuh | Required for full integration | Collects endpoint events, correlates, and presents alerts. |
| Wazuh 5 indexer collector | Implemented; bounded lab collection verified | HTTPS-only, CA-verified read-only collection with mapping/pagination probes, overlap, fsynced transaction journal, durable deduplication, and bounded retention. |
| Access Sentinel adapter | Implemented | Normalizes supported Wazuh authentication events and records data quality. |
| Causal stateful features | Implemented | Builds prior-event-only identity features. |
| Dataset preparation and temporal split | Implemented | Minimal CSV profile; reviewed normal event IDs are required before model fitting. |
| Wazuh ML profile | Synthetic fixture only | Isolation Forest, sklearn MLP reconstruction model, validation-selected thresholds, and verified artifacts. |
| Wazuh SOC companion dashboard | Implemented and smoke-tested | `wazuh_soc.py` distinguishes synthetic, replay, and live-unvalidated provenance and reads canonical live wrappers. |
| Rule detections | Implemented | Password spraying, brute force, and observed privileged logon evidence. |
| Streamlit | Existing | Dashboard for the synthetic/CERT models; it does not display Wazuh replay results yet. |
| Isolation Forest + Autoencoder | Existing | Trained for the upstream synthetic/CERT schemas, not valid for Wazuh events. |

Suricata and Zeek are optional supporting telemetry, not prerequisites for identity scoring. Velociraptor is optional DFIR follow-up after an alert. Argus SOC's Wazuh, Suricata, Zeek, Velociraptor and attack-gap-fix-retest methodology are compatible with this design; its repository contains infrastructure documentation rather than reusable runtime integration code.

## Supported event mapping

| Source | Observed mapping | Handling |
|---|---|---|
| Linux SSH/PAM accepted password/public key | success | `linux_authentication` |
| Linux SSH/PAM failed password/invalid user | failure | `linux_authentication` |
| Windows Security 4624 | success | `windows_logon` |
| Windows Security 4625 | failure | `windows_logon` |
| Windows Security 4672 | unknown (not a login) | `privileged_logon`; never counted as a second successful authentication |
| Windows account/group event IDs | unknown result | `account_change`; retained for future detection work |
| Logoff/session closed | not an authentication attempt | dropped; never converted to failure |

Wazuh 5 ECS fields are preferred: `event.code`, `event.start`, `@timestamp`, `wazuh.event.id`, `wazuh.agent.name`, `wazuh.agent.id`, `user.target.name`, `user.name`, `source.ip`, `host.name`, `event.outcome`, and bounded `event.original` XML. Actor and target are retained separately. Service/SYSTEM activity is labelled separately from human activity, and loopback addresses are local rather than remote sources.

`unknown` means no value was observed. The `field_states` map identifies `observed`, `derived`, `missing`, `unknown`, and `simulated` values. The adapter never synthesizes a country, resource, or privilege value.
