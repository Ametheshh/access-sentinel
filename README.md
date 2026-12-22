# Access Sentinel

Explainable identity-access anomaly detection, extended with secure Wazuh authentication-event replay and read-only live collection.

> Upstream project: built for Saviynt's NITK Surathkal problem statement, where it placed 3rd. The Wazuh adapter, replay examples, SOC documentation, and tests here are later integration work; they were not part of that award.

## Project overview

Access Sentinel is an identity-access monitoring project with two deliberately
separated paths: the original synthetic/CERT anomaly-analysis dashboard and a
secure Wazuh 5 authentication-monitoring integration. The Wazuh path normalizes
untrusted telemetry, evaluates deterministic detection rules, and presents
**live-unvalidated** SOC telemetry without applying the upstream ML models to
real events.

```mermaid
flowchart LR
  A[Wazuh authentication alert] --> B[Validated adapter]
  B --> C[Causal feature state]
  C --> D[Evidence-based detections]
  D --> E[Enriched JSONL]
  E --> F[Wazuh / analyst]
  C -. separately trained profile required .-> G[Future IF + AE ensemble]
```

## Architecture and data boundaries

- `app.py` remains the original synthetic/CERT model dashboard.
- `integrations/wazuh/` normalizes Wazuh 5 ECS-style authentication telemetry,
  derives causal features, and evaluates deterministic rules without loading a
  live model.
- `wazuh_soc.py` is the separate SOC companion view for replay, synthetic
  fixtures, and **live-unvalidated** canonical telemetry.
- Raw Wazuh documents, credentials, certificates, local checkpoints, and live
  output are ignored by Git. Only minimal canonical records are retained
  locally; raw `event.original` is not stored by the collector.

## Technology stack

Python 3.11/3.12, Wazuh 5 and OpenSearch, Requests, defusedxml, pandas,
scikit-learn, TensorFlow/Keras, Streamlit, Plotly, SHAP, and `unittest`.

## Key features

- CA-verified HTTPS ingestion with bounded retries, no redirects, interactive
  secret handling, and redacted diagnostics.
- Wazuh 5 ECS/Windows event normalization for 4624, 4625, and 4672, including
  actor/target distinction, UTC time normalization, service/SYSTEM separation,
  loopback handling, and bounded XML parsing.
- Stable `search_after` pagination with mapping/cursor preflight, overlap for
  late events, durable checkpoints, deduplication, and crash recovery.
- Explainable rule detections for password spraying, brute force, and observed
  privilege assignments; alerts are review evidence, not attack proof.
- Separate Streamlit views for original synthetic/CERT analysis and Wazuh SOC
  monitoring, with replay, synthetic, and live-unvalidated provenance labels.

## Verified validation snapshot

- **30 regression tests passed** using sanitized fixtures. They cover Windows
  and Linux normalization, TLS/authentication handling, mapping and cursor
  validation, replay/detection behavior, durable deduplication, restart
  recovery, and dashboard-wrapper parsing.
- The operator reported **4,000 documents scanned** across bounded authenticated
  collections. The collector deliberately retains only the latest per-run
  counters, so that cumulative number is operator-supplied rather than
  reconstructible from local state.
- Ignored local storage independently verifies **362 unique canonical event
  IDs** and **24 persisted rule-generated live-unvalidated alerts**. The first
  21 alerts predate stable alert IDs; the three newer stable IDs are unique.
- An authenticated, CA-verified aggregate query found seven Windows `4624`
  events for agent 002, with zero shard failures and six `event.start` values
  near a controlled workstation-unlock window. This establishes Wazuh arrival,
  not one-to-one endpoint correlation or live detection efficacy.

These results do not validate live ML accuracy, prove malicious activity, or
establish exact correlation between controlled endpoint and Wazuh events.

## Installation

Use an isolated environment. The bundled serialized model artifacts are
version-sensitive; Python 3.12 is the documented model environment, while the
Wazuh parser and test suite were also exercised locally on Python 3.11. Do not
replace bundled artifacts from untrusted sources.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --require-virtualenv -r requirements.txt
python -m unittest discover -s tests -v
```

No dependency installation was performed by this implementation pass.

## Demonstration

```powershell
cd access-sentinel
python -m unittest discover -s tests -v
python -m integrations.wazuh.replay examples/wazuh_auth_alerts.jsonl --output data/access_sentinel_replay.jsonl
```

The sanitized sample processes seven authentication events, excludes one logoff, and emits a password-spraying finding. Start the original synthetic/CERT dashboard with `streamlit run app.py`.

For the Wazuh SOC companion view, use a loopback-only listener:

```powershell
streamlit run wazuh_soc.py --server.address 127.0.0.1 --server.port 8511
```

The companion labels the selected provenance and distinguishes stored canonical
events, authentication outcomes, and other security events. Its timeline is UTC.

## Synthetic Wazuh ML demonstration

This is a deterministic, clearly labelled fixture—not live Wazuh validation:

```powershell
python scripts\generate_wazuh_lab_fixture.py --output-dir data\wazuh_synthetic_lab
python -m integrations.wazuh.dataset data\wazuh_synthetic_lab\wazuh_synthetic_lab.jsonl --output data\wazuh_synthetic_lab\dataset.csv --known-normal-event-ids data\wazuh_synthetic_lab\wazuh_synthetic_reviewed_normal_ids.txt --labels data\wazuh_synthetic_lab\wazuh_synthetic_labels.csv --split-dir data\wazuh_synthetic_lab\splits
python -m integrations.wazuh.ml --train data\wazuh_synthetic_lab\splits\train.csv --validation data\wazuh_synthetic_lab\splits\validation.csv --test data\wazuh_synthetic_lab\splits\test.csv --artifacts-dir models\wazuh_synthetic
python -m integrations.wazuh.replay data\wazuh_synthetic_lab\wazuh_synthetic_lab.jsonl --output data\wazuh_synthetic_lab\alerts.jsonl --model-artifacts models\wazuh_synthetic --state-file data\wazuh_synthetic_lab\replay-state.json
streamlit run wazuh_soc.py
```

The Wazuh SOC companion dashboard is separate from `app.py`, so the existing Synthetic and CERT dashboard modes remain unchanged.

On the final synthetic holdout, validation selected Isolation Forest over the tied ensemble; its F1 was `0.833`. The ensemble's fixture-only F1 was `0.870`, but it was not selected from test data. Full results and caveats are in [EVALUATION.md](docs/EVALUATION.md).

To prepare a separate, minimal Wazuh feature dataset without training a model:

```powershell
python -m integrations.wazuh.dataset examples/wazuh_auth_alerts.jsonl --output $env:TEMP\access-sentinel-wazuh.csv --split-dir $env:TEMP\access-sentinel-wazuh-splits
```

It creates chronological train/validation/test files and requires an explicit reviewed event-ID list before any row is marked a normal baseline candidate.

## Live Wazuh 5 collection

The collector uses the existing SSH tunnel at `https://127.0.0.1:19200`, verifies the supplied CA, refuses redirects, validates index mappings and `search_after` pagination before collection, and only reads `wazuh-events-v5*`. It stores minimal canonical records in ignored `data/wazuh_live/` and durable cursors/deduplication state in ignored `data/wazuh_state/`. It never stores a password or raw `event.original`.

Use a short-lived secure environment variable or omit it to receive an interactive `getpass` prompt. Do not put a password in a command line, script, or repository file.

```powershell
$env:WAZUH_INDEXER_CA = "$HOME\Downloads\indexer-ca.pem"
$env:WAZUH_INDEXER_CA_SHA256 = (Get-FileHash $env:WAZUH_INDEXER_CA -Algorithm SHA256).Hash
# Prompts securely if WAZUH_INDEXER_PASSWORD is not already provided by your secret runtime.
python -m integrations.wazuh.live check
python -m integrations.wazuh.live collect --page-size 250 --max-events 1000
python -m integrations.wazuh.live status
```

`check` is intentionally the first live action: it confirms that every resolved index maps `@timestamp` as a date/date_nanos and `wazuh.event.id` as a keyword, then probes the exact stable sort and cursor request. A mapping, authorization, TLS, or pagination failure stops collection rather than risking silent loss. Collection re-reads a five-minute overlap, deduplicates event IDs durably, and checkpoints the exact returned sort precision after each page.

If the broad pattern is heterogeneous, do not collect from it. First run `python -m integrations.wazuh.live inspect-auth --diagnose`; it reports per-data-stream cursor-field types and only the presence of Windows event codes 4624, 4625, and 4672. Select a narrower, homogeneous authentication stream only after reviewing that output, then use its exact pattern with `check`.

For a redacted diagnostic of configuration precedence and request status, use `python -m integrations.wazuh.live check --diagnose`. CLI options take precedence over environment variables, which take precedence over defaults; `.env` files are intentionally not loaded.

The optional `follow` command is foreground-only and must be started explicitly;
this project does not install a service or scheduled task.

## Security engineering decisions

- The live collector is read-only and requires HTTPS with a supplied CA;
  `verify=False` is never used.
- Passwords are accepted only from a secret runtime or a local hidden prompt and
  are not written to files, diagnostics, or command lines.
- Mapping and cursor probes fail closed on TLS, authorization, schema, or
  pagination errors to avoid silent event loss.
- Live storage is Git-ignored, retention-bounded, provenance-labelled, and
  excludes raw XML. Deduplication/checkpoint state uses fsynced atomic writes
  and a recoverable one-event journal.
- Serialized ML artifacts are checksum-verified before deserialization, but
  still require trusted write paths and provenance.

## Detection coverage

| Detection | Evidence | MITRE mapping |
|---|---|---|
| Password spraying | Five distinct users fail from one source IP in 15 minutes | T1110.003 |
| Brute force | Eight failures from one source IP in 15 minutes | T1110 |
| Privileged logon | Observed Windows 4672 | Analyst review; no automatic ATT&CK claim |

An anomaly score is not proof of an attack. MITRE mappings are assigned only when the observed evidence supports them.

## Important limitations

- Synthetic and injected-CERT results are not real-Wazuh performance results.
- The upstream pipeline has future-data leakage in its batch baselines and maps CERT logoffs as failures; see the audit.
- Existing SHAP output explains only the Isolation Forest, not the full ensemble.
- The dashboard verifies checksums in `models/manifest.json` before loading artifacts, but `joblib` artifacts must still be treated as trusted code: protect both artifacts and manifest from untrusted writes.
- Wazuh templates have not been validated against a live manager in this workspace.
- The bounded collector is at-least-once: overlap/deduplication reduces loss and
  handles late arrivals, but events outside the overlap can still be missed.
- Controlled Windows activity has verified Wazuh arrival, but exact per-event
  endpoint correlation and controlled-event live normalization/detection replay
  are not tested. Live ML performance is not evaluated.
- The reserved `wazuh_ai_assistant` wildcard role remains an unresolved least-privilege exception. Tested administrative endpoints return HTTP 403; this integration does not alter Wazuh roles, infrastructure, or passwords.

## Documentation

- [Repository audit](docs/REPOSITORY_AUDIT.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Implementation plan](docs/IMPLEMENTATION_PLAN.md)
- [SOC runbook](docs/SOC_RUNBOOK.md)
- [Controlled Windows authentication validation](docs/WINDOWS_AUTH_VALIDATION.md)
- [Threat model and limitations](docs/THREAT_MODEL.md)
- [Detection rule catalogue](docs/DETECTION_RULE_CATALOG.md)
- [Demo, interview, and portfolio guide](docs/DEMO_AND_PORTFOLIO.md)
- [Evaluation status](docs/EVALUATION.md)
- [Learning guide](README_LEARNING.md)

## Attribution

Preserve original history and attribution when redistributing. No local `LICENSE` file was found; confirm license terms before publishing modified artifacts.
