# Progress

Last updated: 2026-12-22

| Stage | State | Evidence |
|---|---|---|
| Repository/environment audit | Complete with limitations | `REPOSITORY_AUDIT.md` |
| Argus SOC review | Complete | Audit records inspected commit and scope. |
| Canonical schema and adapter | Implemented and unit tested | `integrations/wazuh/` |
| Replay demonstration | Implemented and tested | 2026-11-28: 7 authentication events processed, 1 password-spraying alert. |
| Rule detections | Implemented and tested | password spray, brute force, privileged logon |
| Wazuh feature dataset | Implemented and tested | Minimal schema, deterministic deduplication, causal features, and a reviewed-baseline allow-list. |
| Wazuh temporal split | Implemented and tested | 2026-11-28 sample: train=4, validation=1, test=2; timestamp groups are never split. |
| Wazuh ML profile | Blocked | Requires representative, reviewed normal Wazuh telemetry; sample contains an attack pattern and no baseline candidates. |
| Synthetic Wazuh ML profile | Implemented and tested | Deterministic fixture, reviewed-normal training, validation-only selection, IF + sklearn autoencoder + ensemble, and verified artifacts. |
| Model artifact integrity | Implemented and tested | Dashboard verifies SHA-256 manifest before deserialization; local bundled synthetic and CERT artifacts verified. |
| ML-enriched replay | Implemented and tested | Optional verified-artifact replay, per-feature reconstruction errors, optional IF-only SHAP, and bounded persistent dedupe. |
| Wazuh SOC dashboard | Implemented and smoke-tested | `wazuh_soc.py` returned HTTP 200 locally; it reads supported telemetry/alerts without loading original dashboard models. |
| Live Wazuh 5 collector | Implemented and locally tested | HTTPS-only read-only indexer client, CA checksum option, bounded retries, mapping/cursor validation, exact-sort checkpoint, overlap, fsynced transaction journal, alert/event deduplication, retention, and ignored local storage. |
| Live Wazuh authentication/collection | Bounded lab collection verified | Operator-reported cumulative scan volume is 4,000 documents. Ignored local storage verifies 362 unique canonical records and 24 live-unvalidated rule observations; cumulative scans are not retained in state. |
| Least-privilege exception | Open | Reserved `wazuh_ai_assistant` wildcard role is unresolved. Supplied administrative endpoint checks return 403; this work does not change Wazuh roles or infrastructure. |
