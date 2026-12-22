# Implementation plan

## Completed in this iteration

1. Audited local pipeline and inspected Argus SOC documentation and repository structure.
2. Added a validated canonical Wazuh authentication schema and Linux/Windows adapter.
3. Added causal replay features, sanitized sample telemetry, detection rules, Wazuh rule/localfile templates, and unit tests.
4. Documented the boundary: existing models are not Wazuh-compatible.

## Next stages

1. Build a Wazuh-specific training dataset using only observed/explicitly marked derived fields. **Complete:** `integrations/wazuh/dataset.py` exports a minimal schema and never promotes unknown events to the baseline.
2. Split data by time into training, validation, and untouched test sets; calculate causal features per split. **Complete for dataset preparation:** chronological, timestamp-group-preserving splits are available; features are calculated from earlier events before splitting.
3. Train and compare rule-only, Isolation Forest, autoencoder, and ensemble; calibrate threshold only on validation data. **Partially complete:** the complete profile runs on a deterministic labelled synthetic fixture, with training restricted to 240 reviewed-normal events and selection made on validation only. Genuine Wazuh model validation remains blocked pending authorized reviewed telemetry.
4. Add a trusted artifact manifest/signature process before allowing model loads in the dashboard or service. **Partially complete:** `models/manifest.json` is verified before dashboard deserialization and refreshed after local training. Signed release artifacts and protected manifest storage remain future work.
5. Add a small service with durable, bounded deduplication/state and authenticated Wazuh integration after a live Wazuh endpoint is available. **Implemented locally:** `integrations.wazuh.live` uses CA-verified HTTPS, no redirects, bounded transient retries, mapping and cursor probes, exact-sort checkpoints, five-minute overlap, bounded durable deduplication, and ignored live storage. Live authentication is intentionally unexecuted pending an interactive password.
6. Extend Streamlit to read replay/enriched alerts rather than changing its upstream dataset behavior. **Complete for local replay:** `wazuh_soc.py` is a separate companion view, preserves `app.py`, and passed a localhost HTTP smoke test. Live Wazuh display remains blocked by deployment.
7. Validate in an authorized lab using Argus's attack -> gap -> fix -> re-test methodology.

## Explicitly not implemented

- A Wazuh-trained ML profile, ML risk score, or ML explanation for Wazuh events.
- Live Wazuh manager deployment, ingestion, or dashboard verification.
- Account blocking, SOAR actions, geolocation enrichment, or automatic incident claims.
- Training or scoring a live Wazuh model from unreviewed live data.
- Modifying Wazuh users, roles, passwords, manager/indexer configuration, services, or scheduled tasks. The reserved `wazuh_ai_assistant` wildcard role remains a documented least-privilege exception; tested administrative endpoints returned 403.
