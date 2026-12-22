# Demo, interview, and portfolio guide

## Safe demonstration

1. Run `python -m unittest discover -s tests -v`.
2. Replay `examples/wazuh_auth_alerts.jsonl` into an ignored temporary output.
3. Explain canonicalization, causal features, evidence rules, and provenance.
4. Optionally open `streamlit run wazuh_soc.py`; select **Synthetic fixture**,
   **Replay**, or **Live (unvalidated)** explicitly.
5. Do not demonstrate passwords, raw live logs, model retraining, or response actions.

## Interview questions and short answers

**Why not use a model score as an incident verdict?** It is a ranking signal
with dataset and calibration limitations; observed event evidence and analyst
review are still required.

**How is pagination made reliable?** A verified mapping, stable timestamp and
event-ID sort, raw `search_after` tokens, overlap for late arrivals, durable
deduplication, and a recoverable transaction journal avoid silent cursor loss.

**Why preserve service privilege assignments?** They are often operationally
benign but valuable for baselining and investigation. They are informational
rather than treated like a human privileged logon.

**How are synthetic, CERT, and live data separated?** Separate datasets,
artifacts, provenance labels, and documentation prevent synthetic performance
from being presented as production validation.

## Honest portfolio description

“Built a Python Wazuh 5 authentication-telemetry collector with CA-verified
OpenSearch access, validated ECS normalization, causal features, durable
pagination/deduplication, and a provenance-aware SOC view. Added deterministic
fixtures and failure-recovery tests. Live alerts are explicitly unvalidated
analyst evidence; no production ML performance is claimed.”
