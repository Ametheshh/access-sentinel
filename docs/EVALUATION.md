# Evaluation

This document separates repeatable automated tests, local inspection,
operator-reported live observations, and validation that remains pending.

## Independently verified automated results

On 2026-12-23, `python -m unittest discover -s tests -v` passed all 30
tests. Coverage includes malformed JSON rejection; Linux and Windows
normalization; logoff exclusion; causal feature counts; password-spray
detection; TLS and authentication/authorization error handling; mapping and
pagination checks; exact `search_after` values; restart recovery; late
arrivals; deduplication; stable alert IDs; and dashboard-wrapper parsing.
These use sanitized fixtures and do not authenticate to Wazuh.

The sanitized replay has eight lines: seven supported authentication events
and one logoff. It processes seven events and emits one password-spraying
finding. This is a functional integration result, not a precision/recall or
performance evaluation.

The deterministic synthetic Wazuh fixture contains 400 Linux SSH events:
240 reviewed-normal training events, 80 labelled validation events, and 80
final-test events, including 20 injected off-hours/new-device events. Its
reported final-test comparison is synthetic only:

| Method | Precision | Recall | F1 | PR-AUC | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Rule baseline | 0.000 | 0.000 | 0.000 | 0.125 | 0.500 |
| Isolation Forest | 0.714 | 1.000 | 0.833 | 0.731 | 0.974 |
| MLP autoencoder | 0.714 | 1.000 | 0.833 | 0.714 | 0.971 |
| Ensemble | 0.769 | 1.000 | 0.870 | 0.743 | 0.977 |

Isolation Forest was selected on validation, where it tied the ensemble at
F1 `0.909`; the simpler model wins that tie. The autoencoder reached its
500-iteration limit without convergence. These figures are not live-Wazuh or
enterprise-performance results.

## Locally inspected implementation and persisted state

The source implements a CA-verified, read-only collector with mapping/cursor
validation, atomic journal recovery, overlap/deduplication, and explicit
`live-unvalidated` provenance. Ignored local state was inspected without
emitting telemetry. It contains 362 canonical event wrappers, a matching
362-entry persisted event-ID set, 24 live-unvalidated rule observations,
three post-upgrade stable alert IDs, and no in-flight transaction. The most
recent persisted summary reports 1,000 seen, 0 accepted, 8 duplicates, 992
unsupported, 0 rejected, and 0 new alerts.

This verifies local persistence and state shape, not a live HTTPS session,
cumulative scan totals, endpoint activity, or detection efficacy. Historical
records cannot retroactively gain `source_event_code`, skip reasons, or stable
alert IDs. The retained alerts are review evidence, not malicious-activity
findings.

## Operator-reported live validation evidence

The following was supplied by the operator and was not independently
reproduced during this review:

- Four bounded authenticated collections scanned 4,000 documents in total.
  The cumulative total cannot be reconstructed from latest-run counters.
- A CA-verified authenticated bounded query reported seven Windows `4624`
  events for agent `002`, zero failed shards, and six `event.start` values
  near the controlled workstation-unlock activity. The selected logon-type
  fields were absent.
- The endpoint-side unlock exercise reportedly produced five Security `4624`
  events. A localhost dashboard smoke test reportedly returned HTTP 200, and
  a manual dashboard review is also operator-reported.

These reports do not establish one-to-one endpoint correlation, live detection
efficacy, or live ML performance.

## Pending or unexecuted validation

- One-to-one workstation-unlock correlation, normalization/replay of the
  seven queried records, and the earlier controlled successful-logon result
  are **NOT VERIFIED**.
- No Wazuh-trained production model exists. Live ML precision, recall, F1,
  calibration, latency, throughput, memory, and CPU results are **NOT TESTED**.
- Authenticated mapping/pagination authorization and a visual dashboard review
  have not been independently reproduced in this review.
- The reserved `wazuh_ai_assistant` wildcard role remains an unresolved
  least-privilege exception; no role change was attempted.
- Existing synthetic results use an evaluation set and CERT results use
  injected anomalies with a documented logoff-to-failure limitation. Neither
  represents real-Wazuh or real insider-threat performance.
