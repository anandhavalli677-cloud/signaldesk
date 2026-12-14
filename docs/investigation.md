# Shift handover · 17 June 2026

The [synthetic shift](../samples/shift.jsonl) covers 08:00–09:00 UTC. Its 60 events produce six alerts across three hosts. Review the finance workstation first.

## 1. Finance export and a gap in logging

**Escalate for review.** On `fin-02`, three alerts involve the same account within 6 minutes 20 seconds.

| UTC | Evidence | Observation |
| --- | --- | --- |
| 08:12:30 | EV-012 | `mina` received the admin role (SD102). |
| 08:18:05 | EV-019 | The account exported `vendor-ledger.csv` 5 minutes 35 seconds later (SD103). |
| 08:18:50 | EV-020 | Endpoint auditing was disabled (SD101). |
| 08:24:02 | EV-025 | Auditing resumed after 5 minutes 12 seconds. |
| 08:24:15 | EV-026 | The admin role was revoked. |

A scheduled finance close could explain the export. The records leave the export destination and the reason for disabling auditing unknown. Check the access approval with the finance owner. Compare file transfer records with independent storage logs for the gap before deciding whether any data left the organisation.

## 2. A second export with a different outcome

**Check change ticket CHG-184.** On `ops-01`, `dev` gained admin access at 08:42:12 (EV-046, SD102). Auditing stopped for 30 seconds (EV-047, SD101) and resumed at 08:43:22 (EV-048).

The role was revoked at 08:44:05 (EV-049). The 08:46:12 export of `agent-health.csv` (EV-051) falls inside the 15-minute window, but revocation cleared the grant. That explains the absence of SD103. Ticket updates EV-044 and EV-052 suggest maintenance. Verify the approved host, operator and time window before closing the alerts.

## Remaining alert

On `build-01`, `svc-clean` deleted five distinct archives in 2 minutes 51 seconds (EV-033, EV-034, EV-036, EV-038 and EV-039), triggering SD104. The retention job started just before the deletions and finished 13 seconds later (EV-032 and EV-040). Check its schedule and the retention policy. EV-037 belongs to another host and account, so it contributes nothing to this count.
