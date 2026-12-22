# SOC runbook

## Lightweight replay demonstration

```powershell
cd access-sentinel
python -m unittest discover -s tests -v
python -m integrations.wazuh.replay examples/wazuh_auth_alerts.jsonl --output data/access_sentinel_replay.jsonl
Get-Content data/access_sentinel_replay.jsonl
```

Expected: seven processed authentication events, one password-spraying structured alert, and no event for the final logoff record.

## Build a Wazuh feature dataset (does not train)

```powershell
python -m integrations.wazuh.dataset examples/wazuh_auth_alerts.jsonl --output $env:TEMP\access-sentinel-wazuh.csv --split-dir $env:TEMP\access-sentinel-wazuh-splits
```

This creates a minimal, chronological CSV and time-based splits. It marks no event as a baseline candidate unless you supply a reviewed newline-delimited `--known-normal-event-ids` file. Do not train on the provided spraying sample.

## Synthetic Wazuh ML lab

This test is self-contained and intentionally labelled synthetic:

```powershell
python scripts\generate_wazuh_lab_fixture.py --output-dir data\wazuh_synthetic_lab
python -m integrations.wazuh.dataset data\wazuh_synthetic_lab\wazuh_synthetic_lab.jsonl --output data\wazuh_synthetic_lab\dataset.csv --known-normal-event-ids data\wazuh_synthetic_lab\wazuh_synthetic_reviewed_normal_ids.txt --labels data\wazuh_synthetic_lab\wazuh_synthetic_labels.csv --split-dir data\wazuh_synthetic_lab\splits
python -m integrations.wazuh.ml --train data\wazuh_synthetic_lab\splits\train.csv --validation data\wazuh_synthetic_lab\splits\validation.csv --test data\wazuh_synthetic_lab\splits\test.csv --artifacts-dir models\wazuh_synthetic
python -m integrations.wazuh.replay data\wazuh_synthetic_lab\wazuh_synthetic_lab.jsonl --output data\wazuh_synthetic_lab\alerts.jsonl --model-artifacts models\wazuh_synthetic --state-file data\wazuh_synthetic_lab\replay-state.json
streamlit run wazuh_soc.py
```

Add `--include-shap` to replay only when investigating a small number of flagged ML alerts. It computes Isolation Forest SHAP values only; it does not explain the autoencoder or ensemble.

## Live Wazuh 5 indexer collection

The live collector is read-only. It requires the existing local SSH tunnel, CA file, and a password supplied either through a secure runtime secret or an interactive `getpass` prompt. It does not place a password on the command line and does not change Wazuh configuration.

```powershell
$env:WAZUH_INDEXER_CA = "$HOME\Downloads\indexer-ca.pem"
$env:WAZUH_INDEXER_CA_SHA256 = (Get-FileHash $env:WAZUH_INDEXER_CA -Algorithm SHA256).Hash
python -m integrations.wazuh.live check
python -m integrations.wazuh.live collect --page-size 250 --max-events 1000
python -m integrations.wazuh.live status
```

`check` validates the resolved mapping and executes a one-result stable cursor probe before collection. A 401/403 is not retried; TLS, redirects, malformed responses, unsupported mapping, or cursor failure stop safely. Live records and state stay in ignored `data/wazuh_live/` and `data/wazuh_state/`; only canonical fields are stored, not raw event XML. The output is labelled `live-unvalidated` and is never eligible for automatic model training.

For an authentication/authorization diagnosis, run `python -m integrations.wazuh.live check --diagnose`. It prints the effective non-secret configuration and one status line for each request. Precedence is CLI argument, then environment variable, then the built-in default; `.env` is deliberately not loaded. The check never uses `_count`: it calls `GET /wazuh-events-v5*/_mapping`, then `POST /wazuh-events-v5*/_search` for a one-result pagination probe. HTTP 401 means authentication failed; HTTP 403 means the credential authenticated but lacks permission for the named endpoint.

If mapping validation reports an incompatible backing index, keep collection stopped and run `python -m integrations.wazuh.live inspect-auth --diagnose`. This read-only command enumerates every resolved data stream, shows cursor-candidate field types, and runs bounded aggregation-only searches for event codes 4624, 4625, and 4672. It does not skip incompatible streams or write state. Use a narrower pattern only after the report identifies an authentication-relevant stream whose every backing index has a compatible stable cursor.

For a foreground collector, use `python -m integrations.wazuh.live follow --interval-seconds 30`. Stop it safely between batches from another terminal with `python -m integrations.wazuh.live shutdown`. Do not install it as a service or scheduled task without explicit approval.

## Manual Wazuh Docker deployment — do not run until approved

The official single-node stack needs at least 4 CPU cores, 8 GB RAM, and 50 GB free disk. Docker Desktop is currently stopped and this session cannot verify WSL, RAM, or free disk. After you manually confirm capacity and approve the download, run these commands yourself:

```powershell
# Start Docker Desktop first and wait until `docker version` displays a Server section.
wsl -d <your-WSL-distribution> -u root -- sysctl -w vm.max_map_count=262144
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.11 $HOME\wazuh-docker
Set-Location $HOME\wazuh-docker\single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
docker compose ps
```

Open `https://localhost` only after all three services are running. Keep it local, replace the documented default dashboard password before broader access, and do not expose manager/API ports to the internet. Stop it with `docker compose down`; this preserves volumes. For service logs, use `docker compose logs --tail 100 wazuh.indexer wazuh.manager wazuh.dashboard`.

This is the official Wazuh Docker procedure, adapted only for PowerShell paths. It is not executed or validated here. See [Wazuh Docker deployment documentation](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html).

## Full Wazuh integration (not validated locally)

1. Run the replay/service under a dedicated, non-privileged account and write alerts to `/var/ossec/logs/access-sentinel/` with permissions that prevent untrusted users modifying it.
2. Copy `integrations/wazuh/ossec-localfile.example.xml` into the manager configuration and `integrations/wazuh/rules/100600-access-sentinel.xml` into Wazuh custom rules.
3. Restart Wazuh using the deployment's documented procedure, then use `wazuh-logtest` with a known alert before enabling collection.
4. Ensure the adapter ignores records where `integration=access-sentinel`; this prevents a feedback loop.
5. Validate one authorized failure burst and one benign logon. Record false positives before changing thresholds or enabling notifications.

Do not expose a Wazuh manager, model directory, replay input, or output directory to untrusted write access.

The reserved `wazuh_ai_assistant` wildcard role remains an unresolved least-privilege exception. Administrative endpoint checks returned 403; do not attempt to change roles, users, passwords, or infrastructure from this integration.
