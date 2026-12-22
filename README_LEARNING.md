# Access Sentinel learning guide

This is a beginner-to-advanced guide to what the repository actually implements. **Implemented** means source exists; **tested** means covered by the local unit/replay check; **proposed** means a next step, not an achievement claim.

## Project in 30 seconds

Access Sentinel converts identity events into behavior features and uses an Isolation Forest plus an autoencoder to flag unusual synthetic or CERT-derived activity. The Wazuh extension normalizes raw security alerts, preserves field quality, calculates features only from earlier events, and emits evidence-based findings such as password spraying. The upstream models were not trained on Wazuh events, so the extension does not pretend to score them.

## 1. Cybersecurity and identity fundamentals

The CIA triad means confidentiality (only authorized disclosure), integrity (correct, untampered data), and availability (systems remain usable). Authentication establishes identity, authorization decides permissions, and accounting records actions. IAM manages identities; IGA governs entitlement lifecycle; PAM protects privileged accounts. RBAC grants by role, while ABAC evaluates attributes such as department or device. Least privilege limits permissions and Zero Trust re-verifies rather than trusting a network position.

ITDR detects identity misuse. UEBA compares behavior to a baseline. Compromised credentials can enable account takeover; an insider can misuse legitimate rights. Credential stuffing reuses leaked passwords, password spraying tests few passwords across many users, brute force tries many guesses, and lateral movement uses one foothold to reach another system. Only password spraying and brute force evidence are **implemented and tested** here.

Interview phrasing: “An unusual identity event is a lead, not proof of compromise. I preserve the raw reference and give an analyst the evidence needed to decide.”

## 2. SOC fundamentals

A SOC collects telemetry, triages alerts, investigates incidents, and improves detections. A SIEM stores and correlates logs; SOAR automates response; IDS detects and IPS blocks; EDR focuses endpoints, NDR networks, HIDS hosts, and XDR combines sources. An event is a record, an alert needs investigation, and an incident is confirmed or actively managed. Alert fatigue is excessive low-value alerting.

MITRE ATT&CK provides a shared technique vocabulary. An IOC is an artifact (IP, hash); an IOA is behavioral evidence. The project maps T1110.003 only when five distinct users fail from one IP in 15 minutes. It does not label every anomaly T1078 Valid Accounts.

## 3. Technology stack

Wazuh agents collect endpoint telemetry; a manager applies decoders/rules; indexer/dashboard enable search and investigation. Suricata is signature-oriented NIDS, while Zeek produces protocol metadata. Velociraptor supports endpoint forensics. Streamlit builds the existing `app.py` ML dashboard.

Argus SOC documents a Wazuh central node, Suricata/Zeek edge sensor, Velociraptor, and attack → gap → fix → re-test validation. This project uses that architecture and method as a reference, not as a required dependency. Wazuh is needed only for a full SOC deployment; Suricata, Zeek, and Velociraptor are optional supporting context.

| Choice | Alternative | Trade-off |
|---|---|---|
| Wazuh | Splunk, Elastic Security, Sentinel | Open-source control versus commercial/cloud ecosystem and scale. |
| Suricata | Snort | Both are signature NIDS; rules and operations decide. |
| Zeek | Suricata | Protocol evidence versus signature alerting; use together when practical. |
| Streamlit | Grafana/Wazuh Dashboard | ML exploration versus operational dashboarding. |

## 4. Data engineering

Raw logs may be unstructured text or structured JSON/CSV. Parsing extracts fields; schema validation rejects bad input; ETL means extract, transform, load. Batch processing handles a complete file, while stream processing handles arriving events. Schema normalization standardizes names and meaning; numeric normalization rescales values for a model.

`CanonicalAuthEvent` in `integrations/wazuh/schema.py` turns a raw alert into values plus provenance:

| Raw input | Canonical value | State |
|---|---|---|
| `data.srcip=198.51.100.44` | `source_ip=198.51.100.44` | observed |
| no country field | `source_country=unknown` | unknown |
| no resource field | `resource=unknown` | missing |

The upstream `MinMaxScaler` uses `(x - min) / (max - min)`. Z-score scaling uses `(x - mean) / standard deviation`; robust scaling uses median/IQR. One-hot encoding creates a numeric column per category. These transformations are not a license to fabricate missing production data.

A rolling window describes recent behavior. `StatefulFeatureBuilder.transform()` calculates the feature, then saves the event. Thus the 02:06 event uses previous events but cannot affect its own login count. That is causal. Cold start means no prior history; it is exposed as `cold_start=1`, not hidden with an invented baseline. Training-serving skew is why Wazuh needs a separate profile: its fields differ from the synthetic training schema. `integrations/wazuh/dataset.py` now exports that minimal profile, deduplicates event IDs, and makes chronological train/validation/test splits without splitting matching timestamps. It sets `baseline_candidate=0` unless a reviewer supplies a trusted normal-event ID list; parsing a log never proves it is normal.

## 5. ML foundations

AI is a broad category; machine learning learns patterns from data; deep learning uses multi-layer networks. Supervised learning uses labels; unsupervised learning identifies structure without labels. Anomaly detection is useful in security because confirmed attacks are scarce and evolve. Features are inputs, labels are known outcomes, training fits a model, and inference applies it. Validation selects choices; the final test set must remain untouched.

Overfitting memorizes training behavior; underfitting misses signal. Imbalance makes accuracy misleading: 99 normal predictions out of 100 can be 99% accurate but catch zero attacks. Drift is change in behavior or its relationship to risk. The audit found future-data leakage in upstream whole-batch baselines and threshold selection on an evaluation dataset.

## 6. Isolation Forest

Isolation Forest makes random split trees. A point isolated in fewer splits has a shorter path length and is more anomalous. `train_models.py` uses 200 trees, `max_samples=256`, and contamination `0.001`. Example: normal logins are 08:00–18:00; a 03:00 login separates after two splits while normal hours need six, producing a higher anomaly signal.

It is efficient and unlabeled, but rarity is not maliciousness. LOF measures local density; One-Class SVM can be expensive and sensitive; DBSCAN finds dense clusters; z-score needs stable distributions. Rules are better for known, explainable behavior. This project keeps the upstream forest and adds rules for directly evidenced patterns.

## 7. Autoencoder

A neuron combines inputs with weights and bias then applies an activation. An autoencoder has an encoder, smaller latent bottleneck, and decoder that reconstructs input. Reconstruction error commonly uses mean squared error: `mean((x - reconstruction)^2)`. Gradient descent/backpropagation update weights; epochs, batches, and learning rate affect training.

`build_autoencoder()` creates dense ReLU layers, dropout, a bottleneck, and a sigmoid output. High error means unlike its learned normal data, not proven malicious. PCA is a simpler linear reconstruction method; LSTM autoencoders suit sequences but need appropriate data and more resources. TensorFlow is used upstream, not in replay.

## 8. Ensemble and risk score

The upstream formula is:

```text
IF_norm = (1 - IF_score) / 2
AE_norm = min(AE_error / AE_p95_threshold, 1)
risk = 100 * (IF_norm + AE_norm) / 2
```

Worked example: IF score `-0.4` becomes `0.7`; AE error twice its threshold caps at `1`; risk is `85`. This is an anomaly score, not an 85% compromise probability. Probability calibration needs representative labels and a validation set. Current synthetic performance is not final held-out performance because threshold tuning uses `poisoned_10.csv`.

## 9. Explainability

SHAP estimates feature contributions relative to a baseline. Local explanations describe one result; global importance summarizes many. `app.py` uses `shap.TreeExplainer` on the Isolation Forest. It does not explain autoencoder error or the combined score. Per-feature reconstruction differences can be helpful, but attribution is not causal proof. LIME and permutation importance are alternatives with stability/cost trade-offs.

## 10. Evaluation

True positive: attack correctly flagged. False positive: normal event alerted. False negative: attack missed. Precision is `TP/(TP+FP)`, recall is `TP/(TP+FN)`, F1 is their harmonic mean. ROC-AUC and PR-AUC measure ranking; PR-AUC is often more useful for rare attacks. Latency is event-to-result time and throughput is events per second.

`docs/EVALUATION.md` contains the only executed results: adapter/replay behavior. Synthetic, injected-CERT, and eventual real-Wazuh results must be reported separately.

## 11. Integration engineering

APIs exchange requests/responses; webhooks send events; polling asks repeatedly; queues buffer producers and consumers. This project uses JSONL replay because it needs no infrastructure and is reproducible. `event_id` is deterministic, but durable deduplication, retries, backpressure, and restart recovery are **proposed**, not done. The adapter rejects malformed JSON and skips records marked `integration=access-sentinel`, preventing feedback loops.

The Phase 2 implementation adds a bounded `PersistentDeduplicator` in `integrations/wazuh/state.py`. It writes an atomic checkpoint every 100 accepted events and at normal replay completion. This avoids slow disk writes for every event. The trade-off is that an interrupted batch can replay up to the last 100 events, which downstream alert IDs must tolerate. `replay.py` labels alerts as `rule` or `ml`, applies a verified Wazuh model only when `--model-artifacts` is supplied, and computes SHAP only with `--include-shap` for flagged ML events.

## 12. Infrastructure and DevSecOps

Virtual environments isolate Python dependencies. Containers package applications; Docker Compose starts several services; VMs provide stronger OS isolation. Native Python replay is the lightest mode. A full Wazuh lab needs separate capacity planning. Store secrets outside Git, restrict model and output writes, use non-administrator service accounts, and never load `joblib` artifacts from an untrusted path: pickle deserialization can execute code. `model_artifacts.py` now verifies SHA-256 values in `models/manifest.json` before the dashboard deserializes artifacts; this detects changes only when the manifest is protected too. A signed release/provenance process is still proposed.

The selected future Wazuh deployment is the official Docker single-node stack: one manager, one indexer, and one dashboard. It is resource-efficient relative to a cluster, but still needs 4 cores, 8 GB RAM, and 50 GB free disk. Docker Desktop must be running and WSL2's `vm.max_map_count` must be configured. The environment check found 16 logical processors, but it could not read RAM/disk or enumerate WSL; therefore live deployment remains untested. `docs/ENVIRONMENT.md` and `docs/SOC_RUNBOOK.md` contain the manual, approval-required steps.

## 13. End-to-end walkthrough

1. `WazuhAuthAdapter.parse_line()` parses Wazuh JSON.
2. `adapt()` recognizes Linux/PAM descriptions or Windows Security IDs and creates `CanonicalAuthEvent`.
3. `StatefulFeatureBuilder.transform()` calculates prior-event-only frequency, failure, device, hour, and cold-start fields.
4. `AuthenticationDetections.evaluate()` checks objective evidence.
5. `replay()` writes enriched JSONL. The Wazuh XML files are templates for collection/rules.

The Wazuh flow is now `generate_wazuh_lab_fixture.py` (synthetic only) → `dataset.py` → `ml.py` → verified artifacts → `replay.py` → `wazuh_soc.py`. `ml.py` fits its `MinMaxScaler` only on reviewed-normal training rows, calibrates on validation, keeps test data untouched until comparison, and selects the simplest ML model on validation F1. In the fixture, Isolation Forest tied the ensemble on validation and was selected. The final synthetic test is only a comparison: the ensemble happened to score F1 `0.870`, while the selected forest scored `0.833`; choosing based on that result would be test leakage. `wazuh_soc.py` served a local HTTP 200 smoke test, but it does not prove a live Wazuh connection. The upstream flow remains `data_pipeline.py` → `train_models.py` → `app.py`.

## 14. Analyst workflow

For a spray alert, verify user IDs, source IP, time window, host, and original references. Check whether the IP is NAT/VPN/scanner infrastructure. Look for success after failures, endpoint context in Wazuh/Velociraptor, and network context in Zeek/Suricata. Record disposition, tune only after an authorized re-test. A misconfigured service trying several accounts is a realistic false positive.

## 15. Decision matrix

| Selected | Alternative | Rationale | When alternative wins |
|---|---|---|---|
| JSONL replay | Webhook, message queue | Small, reproducible laptop demo | Durable live scale needs API/queue |
| Separate Wazuh profile | Reuse synthetic model | Prevent fabricated-field skew | Never reuse unless schemas match |
| Causal state | Batch aggregate | Avoid future leakage | Persistent state needed in production |
| Rule detections | ML-only | Explicit, auditable evidence | ML may find novel behavior after valid training |
| No auto-block | SOAR response | Identity false positives are disruptive | Validated mature response playbooks |

## 16. Interview preparation

One-minute explanation: “I preserved the upstream ensemble dashboard and made its limitations explicit. I added a Wazuh adapter that validates event data, labels missing values, excludes logoffs, builds causal behavior features, and produces evidence-based alerts. I intentionally did not feed Wazuh data into a synthetic model because that would make unsupported security claims. My next step is a time-split Wazuh training/evaluation profile.”

Live demo: run `python -m unittest discover -s tests -v`; replay the example; show the `T1110.003` JSON record; trace it to the five failed events; explain why the logoff is ignored; show `docs/REPOSITORY_AUDIT.md` for limitations.

### 75 project questions and answers

1. What does the project solve? Identity-event prioritization for analyst review.
2. Is risk a compromise probability? No, the upstream score is uncalibrated.
3. Why separate Wazuh features? To prevent training-serving skew.
4. What is causal engineering? No future event affects current features.
5. What leakage was found? Whole-batch baselines include future behavior.
6. Why exclude logoff? It is not failed authentication.
7. Spray rule? Five unique users from an IP in 15 minutes.
8. Brute-force rule? Eight failures from an IP in 15 minutes.
9. Why unique users? It distinguishes spraying from retries.
10. Why no T1078 for anomaly? Statistical novelty is insufficient evidence.
11. What is cold start? No prior user history.
12. How handled? `cold_start=1`, not fabricated baseline.
13. What does Windows 4624 mean? Successful logon.
14. What does 4625 mean? Failed logon.
15. What does 4672 mean? Privileges assigned to a logon.
16. What is Wazuh's role? Collection, correlation, investigation.
17. Suricata vs Zeek? Signatures versus protocol metadata.
18. Velociraptor's role? Endpoint evidence gathering.
19. Why Isolation Forest? Fast unlabeled outlier detection.
20. Why autoencoder? Learns normal reconstruction patterns.
21. What does SHAP explain? Only Isolation Forest here.
22. Why accuracy is weak? Attacks are rare.
23. Precision? Fraction of alerts that are true.
24. Recall? Fraction of attacks detected.
25. F1? Harmonic mean of precision/recall.
26. Threshold selection? Validation set only.
27. Data poisoning? Manipulated training data.
28. Evasion? Crafting events to avoid detection.
29. Log injection defense? Validate/limit fields and JSON-serialize output.
30. Pickle risk? Untrusted loads can execute code.
31. Model protection? Access control, provenance, signatures/hashes.
32. Model drift? Changed data or meaning of patterns.
33. False-positive response? Verify, document, tune, re-test.
34. False-negative response? Reproduce authorized scenario, fix, re-test.
35. Why no blocking? Errors can disrupt legitimate access.
36. Idempotency? Replayed event gives no duplicate effect.
37. Is durable dedupe complete? No; proposed.
38. Least privilege here? Service has no admin/model-write rights.
39. How represent unknown? `unknown` plus field state.
40. Is country geolocated? No.
41. Observed vs derived? Raw value versus computed feature.
42. What is a SIEM? Search/correlation platform.
43. Alert vs incident? Alert needs validation; incident is managed.
44. Why replay? Safe repeatable demo.
45. Live validation? `wazuh-logtest`, controlled events, re-test.
46. Backpressure? Slow/buffer input when overloaded.
47. Resource limits protect? Availability under alert floods.
48. IOC? Artifact such as IP/hash.
49. IOA? Suspicious behavior pattern.
50. Why MITRE? Common coverage language, not proof.
51. Feature? Model input measurement.
52. One-hot encoding? Numeric representation of categories.
53. MinMax scaling? Comparable model input ranges.
54. Reconstruction error? Input-output difference.
55. Contamination? Forest's expected outlier setting.
56. SHAP baseline? Reference expected output.
57. Calibration curve? Predicted versus observed probability.
58. Why score not probability? No calibration data/model.
59. Temporal split? Train earlier, test later.
60. Why sort events? Correct chronological windows.
61. Out-of-order policy? Mark now; robust state policy is proposed.
62. Unit tests prove? Named mappings and rule behavior.
63. They do not prove? Live Wazuh/ML efficacy.
64. Why no Kubernetes? No demonstrated scale need.
65. Docker vs VM? Shared kernel versus stronger OS isolation.
66. Secret handling? Environment/secret store, not Git.
67. Secure configuration? Safe defaults and restricted access.
68. Hardware requirement? Replay is minimal; full SOC unmeasured.
69. Argus lesson? Attack-gap-fix-retest.
70. New contribution? Adapter, schema, replay, docs, tests.
71. Upstream functionality? Models and Streamlit dashboard.
72. Known blocker? No live Wazuh/representative model data.
73. Next step? Obtain reviewed normal Wazuh telemetry, then train on the implemented time-split profile and compare it to the synthetic-only result.
74. Why preserve raw reference? Analyst traceability.
75. Most important limitation? Do not claim Wazuh ML detection until trained and measured.

## 17. Glossary and learning roadmap

Glossary: **ABAC** access by attributes; **AE** autoencoder; **baseline** expected behavior; **causal** no future data; **CERT** insider-threat research data; **decoder** log parser; **F1** precision/recall balance; **IF** Isolation Forest; **IOC/IOA** artifact/behavioral indicators; **MITRE** ATT&CK knowledge base; **PAM** privileged access management; **RBAC** access by role; **SIEM** correlation platform; **SOC** security operations; **UEBA** behavior analytics.

Exercises: (1) change a sanitized sample and predict its canonical state, then run tests. (2) add a 4624 unit test in `tests/test_wazuh_integration.py`. (3) make an authorized failure burst and verify the rule. (4) run `integrations.wazuh.dataset` and inspect why every unreviewed row has `baseline_candidate=0`. (5) validate a rule with `wazuh-logtest` in a lab. Use primary documentation from Wazuh, MITRE ATT&CK, scikit-learn, TensorFlow/Keras, and SHAP.
