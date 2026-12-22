# Controlled Windows authentication validation

Status: **partially executed; Wazuh correlation pending**. Run only in the approved Windows-Host lab window with a designated test account and an observer.

## Guardrails

- Use a non-production test account and an approved test workstation.
- Do not alter Wazuh rules, endpoint logging, passwords in this repository, or perform password spraying.
- Record only aggregate outcomes here. Raw Windows events, usernames, IP addresses, and XML remain in ignored live storage.
- Run one bounded collector invocation after each exercise; do not use continuous collection.

## Exercises

| Exercise | Controlled action | Expected observation | Acceptance check |
|---|---|---|---|
| Successful logon | Sign in once with the designated valid test account. | Windows Security 4624; a canonical success. | One normalized event; no failure detection. |
| Failed logon | Make one deliberately invalid interactive sign-in attempt, then stop. | Windows Security 4625; a canonical failure. | One failure; no brute-force/spray finding from one attempt. |
| Privilege assignment | Perform one approved privileged sign-in with the test administrator. | Windows Security 4672; `privileged_logon` with result `unknown`. | Never increments successful-logon counts. Human assignment is medium review evidence; SYSTEM/service assignment is informational but retained. |

## Per-exercise procedure

1. Note a UTC start/end window outside this repository.
2. Perform exactly one controlled action from the table.
3. Run `python -m integrations.wazuh.live check --index-pattern wazuh-events-v5-system-activity`; stop if it fails.
4. Run one bounded collection: `python -m integrations.wazuh.live collect --index-pattern wazuh-events-v5-system-activity --max-events 1000`.
5. Review aggregate state only: accepted/rejected/skipped counts, `skipped_by_reason`, event-code totals, alert IDs, and checkpoint movement.
6. Record whether the expected code was observed. A missing event is not proof the action did not occur; investigate timing and forwarding separately.

## Stop conditions

Stop and preserve state if preflight fails, an unexpected account lockout or endpoint impact occurs, or an alert suggests activity outside the planned exercise. These exercises validate telemetry handling, not detection efficacy.

## Execution evidence

The following is sanitized aggregate evidence. It does not contain raw Windows
events, principals, addresses, event XML, or credentials.

### Successful logon — 2026-12-22

**Expected:** one Windows Security `4624`, normalized as a successful
authentication event, with no password-spray or brute-force finding.

**Observed:** the operator recorded the start time as `2026-12-22T19:02:45Z`.
The first preflight returned HTTP 401 after a local password entry; no collection
ran from that attempt. Two subsequent preflights passed and confirmed a
`date_nanos` timestamp with a keyword event ID. The one bounded collection saw
1,000 documents, accepted 0, identified 8 duplicates, rejected 0, skipped 992
unsupported documents, and produced 0 alerts. The durable state is version 2,
has no in-flight transaction, and contains 362 unique canonical records.

**Result: NOT VERIFIED.** No new canonical `4624` was persisted by this bounded
run. This does not establish that the Windows action or Wazuh forwarding failed:
the run was capped at 1,000 sorted documents and duplicate counters do not retain
event-code detail. Consequently, normalization and expected no-alert behavior
for the controlled sign-in are not yet evidenced. Do not infer a detection result
from the zero-alert count.

### Workstation unlock — 2026-12-22

**Expected:** Windows Security `4624` records for the approved unlock activity,
with the logon type retained when Wazuh supplies it.

**Observed at the endpoint:** five `4624` records: logon type 7 (2), logon type
11 (2), and logon type 5 (1), at the recorded UTC activity time
`2026-12-22T19:18:12Z`.

**Wazuh result:** the authenticated, bounded aggregate-only verifier found seven
agent-002 `4624` events, with zero failed shards. Six `event.start` values were
near the endpoint activity window. The selected logon-type fields were absent;
this means the authentication events existed but that those fields were not
supplied, not that the events were absent.

**Access Sentinel result: NOT TESTED for this activity.** The aggregate query
intentionally omitted principal and raw-event fields, so it cannot support an
isolated canonical-normalization replay or one-to-one correlation with the five
endpoint records. No supplemental raw-document query was run, and no primary
collector state, data, or deduplication record was changed.
