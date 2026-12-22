# Detection rule catalogue

Rules are evidence signals for analyst review. They are not attack verdicts.

| Rule | Trigger | Scope / suppression | Severity | ATT&CK |
|---|---|---|---|---|
| Password spraying | Five distinct human users fail from one non-loopback source in 15 minutes. | SYSTEM/service and loopback failures do not contribute. | High | T1110.003 |
| Brute force | Eight human failures from one non-loopback source in 15 minutes. | SYSTEM/service and loopback failures do not contribute. | High | T1110 |
| Human privilege assignment | Observed 4672 classified as human. | Kept as review evidence; not an authentication success. | Medium | None assigned |
| SYSTEM/service privilege assignment | Observed 4672 classified as SYSTEM/service. | Retained as an informational observation to reduce operational noise. | Info | None assigned |

The causal feature builder calculates values from prior events only. The separate
synthetic Wazuh ML profile is never applied to live-unvalidated collection data.
Unusual-login signals remain feature/model review inputs, not a standalone live
rule, because no reviewed live baseline exists.
