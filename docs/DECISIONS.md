# Decisions

| Decision | Rationale | Rejected alternative |
|---|---|---|
| JSONL replay first | It is reproducible on a student laptop and needs no SOC stack. | Installing Wazuh/Argus infrastructure before validating parsing. |
| Separate Wazuh feature profile | Existing data depends on fabricated country/resource/device values and leaks future context. | Feeding Wazuh events into the upstream synthetic model. |
| Evidence-only MITRE mappings | A score alone does not prove an ATT&CK technique. | Tagging every high anomaly as T1078. |
| Exclude logoff | A logoff is not a failed authentication. | Mapping non-logon activity to failure. |
| No automatic response | False positives and unvalidated identity data can be disruptive. | Automatic account suspension/blocking. |
| Require reviewed baseline IDs | Unlabeled telemetry can contain attacks or outages; the dataset tool exports `baseline_candidate=0` unless IDs are explicitly reviewed. | Treating all parsed events as normal for unsupervised training. |
| Split by time before model fitting | Future behavior must not influence threshold/model selection, and one timestamp must remain in one partition. | Random row split. |
| Verify checksums before deserialization | `joblib` can execute code while loading; a protected manifest detects unexpected local changes before loading. | Loading any file merely because its path ends in `.pkl`. |
| Use sklearn MLP autoencoder for the Wazuh profile | It keeps the separate profile lightweight and reproducible with the existing scikit-learn dependency. | Requiring TensorFlow for a small lab fixture. |
| Select model on validation only | The final test partition must remain an unbiased comparison. | Choosing the model with the best final-test F1. |
| Keep Wazuh SOC view separate | It preserves the original `app.py` modes and avoids loading ML artifacts just to view JSONL telemetry. | Reworking the existing dashboard's initialization path. |
| Use a read-only indexer client with a local CA | The Wazuh 5 tunnel exposes OpenSearch, so a small HTTPS client can collect events without manager write privileges or infrastructure changes. | Disabling certificate checks or granting administrative Wazuh access. |
| Verify mapping and cursor before collection | Stable `@timestamp` plus keyword `wazuh.event.id` sorting is required to paginate without an implicit offset limit or silent gaps. | Blind `from`/`size` pagination or assuming mappings. |
| Re-read a bounded overlap and deduplicate locally | Late arrivals are expected; an atomic local state plus a 50,000-ID bound gives crash-tolerant at-least-once collection without storing raw documents. | Advancing a timestamp-only cursor and silently dropping late events. |
| Keep live data unvalidated and rules-only | Unreviewed production telemetry is not a model baseline. Rules remain inspectable evidence and live results cannot claim ML performance. | Training/scoring against synthetic artifacts or treating an anomaly score as proof. |
| Require full mapping access before collection | The stable cursor depends on every target index having sortable `@timestamp` and keyword `wazuh.event.id`; count access does not establish that. The preflight now rejects any target index missing either field. | Skipping mapping checks or treating a successful `_count` as search/cursor authorization. |
| Preserve raw date-nanos sort values | OpenSearch 3.6 rejects a `format` member in a field-sort object. The original numeric sort value is the exact `search_after` token; a source timestamp is retained separately only to calculate the overlap boundary. | Coercing a nanosecond sort value through Python datetime or using the unsupported sort format. |
