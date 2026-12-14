# SignalDesk

[![Tests](https://github.com/anandhavalli677-cloud/signaldesk/actions/workflows/tests.yml/badge.svg)](https://github.com/anandhavalli677-cloud/signaldesk/actions/workflows/tests.yml) · Python 3.10+ · Standard library · Offline HTML and JSON

**Which new Windows accounts received local administrator access, and was it removed?** SignalDesk monitors the local Windows Security log or a growing JSON Lines file, connects related events and produces a searchable evidence timeline. Analysts can check a temporary access request without uploading company logs.

[Live monitoring guide](docs/live.md) · [Investigation challenge](docs/challenge.md) · [Worked case](docs/windows.md)

## Start here

Choose **Code → Download ZIP**, extract the project and open **demo/replay.html** in a browser. In 15 seconds you can watch an account receive and lose admin access. The replay uses synthetic events and requires no installation.

For live Windows monitoring, run the following command in PowerShell from the extracted folder on an authorised computer with Python 3.10+ and permission to read the Security log.

```powershell
py -m signaldesk.live --windows
```

Open **reports/live.html** after the first check. The monitor polls every five seconds by default. The report pauses while you review evidence. Press Ctrl+C in the terminal to stop collection. The [guide](docs/live.md) also includes a cross-platform exercise that appends new events while the monitor runs.

## A four-minute change on FIN-07

The sample tracks a temporary support account. Two different people made the changes, so matching operator names would miss the connection.

| UTC | Record | Observation | Review decision |
| --- | --- | --- | --- |
| 09:00 | 8201 | `neha` created `temp-support` | Start an account timeline. |
| 09:01 | 8205 | The account joined Users | Exclude this ordinary group change. |
| 09:04 | 8214 | `ravi` added it to Administrators | Flag the grant four minutes after creation. |
| 09:19 | 8259 | The account left Administrators | Record 15 minutes of observed membership. |
| 09:23 | 8271 | The account was deleted | Verify the support ticket and review activity during the grant. |

The report links the creation and grant by **computer and recipient security identifier (SID)**. It also preserves the individual operators and source record numbers. A separate log clear on OPS-03 stays in its own timeline.

## Explore a complete snapshot

1. Double-click **demo/windows.html** to explore the report without installing anything.
2. Select **New account granted admin access**. Compare records 8201 and 8214 in the evidence panel.
3. Select **View related events** to find the removal and deletion. Decide whether the evidence is enough to close the ticket.

To generate a fresh report, open PowerShell in the project folder and run the following commands.

```powershell
py -m signaldesk samples/windows.xml --out reports/windows
Start-Process .\reports\windows\report.html
```

On Linux or macOS, use `python3 -m signaldesk samples/windows.xml --out reports/windows` and open `reports/windows/report.html`. The [Windows guide](docs/windows.md#use-an-authorised-windows-export) includes a read-only event query for an authorised computer. Use XML exports. Binary EVTX files require conversion first.

## What the rules flag

| Rule | Priority | Condition |
| --- | --- | --- |
| SD106 | High | First admin grant within 30 minutes of account creation on the same host |
| SD105 | High | Audit log cleared |
| SD103 | High | Data export within 15 minutes of an admin grant with no intervening revocation |
| SD101 | High | Audit logging disabled |
| SD102 | Medium | Admin role granted |
| SD104 | Medium | Five distinct files deleted by one account on one host within five minutes |

All time windows include the boundary. A grant can trigger both SD102 and SD106. That is one grant with two reasons for review. The Windows adapter covers creation, deletion, local Administrators membership and log clearing. The JSON Lines format supports all six rules.

## Second case · Finance export

Run `py -m signaldesk` to analyse [60 synthetic audit events](samples/shift.jsonl) or open **demo/shift.html**. The report contains three high and three medium alerts. Search for `mina` to see an export after an admin grant. Compare it with `dev`, whose role was revoked before another export. The [shift handover](docs/investigation.md) explains the difference.

For your own data, provide one UTF-8 JSON object per line with these six required string fields.

```json
{"id":"EV-019","time":"2026-06-17T08:18:05Z","actor":"mina","host":"fin-02","action":"data.exported","target":"vendor-ledger.csv"}
```

Use a unique ID and a timestamp with seconds and a time zone. For role events, `actor` is the recipient and `target` is `admin`. The [engine](signaldesk/engine.py) keeps the first valid event per ID, orders events by time and preserves input order on ties. Rejected records and duplicates are counted. Unknown actions remain available in the event log.

## Verify and automate

```powershell
py -m unittest discover -v
py -m signaldesk samples/shift.jsonl --out reports/shift --fail-on high
```

Each run writes `report.html` and `report.json` in the selected directory, replacing prior reports there. The JSON contains the source SHA-256 digest, events, alerts, evidence IDs and input diagnostics. Windows reports add operator details and grant follow-up.

| Exit code | Meaning |
| --- | --- |
| 0 | Analysis completed and no requested threshold was met |
| 1 | At least one alert met the requested `--fail-on high` or `--fail-on medium` threshold |
| 2 | Input or output error, invalid arguments, or no usable events |

[GitHub Actions](https://github.com/anandhavalli677-cloud/signaldesk/actions/workflows/tests.yml) runs the tests, rebuilds the reports and replay, checks controls in Chrome and exercises the PowerShell reader with a synthetic source on Windows.

## Scope and privacy

The included records are synthetic. Real exports and reports can contain account names, host names and filenames. Keep them private. Processing happens locally in memory, so use bounded exports. A missing removal record leaves current access unknown. Check permissions with the system owner before drawing conclusions. SignalDesk makes no account or permission changes.

## SQL benchmark

[Pass@2 and Pass@6](benchmarks/README.md) evaluate six saved AI-generated SQL answers against the new-admin rule. Each answer runs on 11 labelled cases and 40 reproducible event streams. See the task, original answers and scoring limits in the benchmark guide.
