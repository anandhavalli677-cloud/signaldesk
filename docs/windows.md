# Investigating Windows Security events

Run the [synthetic Event Viewer XML sample](../samples/windows.xml) from the project root in PowerShell.

```powershell
py -m signaldesk samples/windows.xml --out reports/windows
```

Expect **three alerts** from six source records. SignalDesk keeps five records and ignores the Users group change. Two alerts describe the same grant. The third belongs to a separate computer. All times below are UTC on 17 June 2026.

## FIN-07 · Who received administrator access?

| Time | Record | Event ID | Evidence |
| --- | --- | --- | --- |
| 09:00 | 8201 | [4720][create] | `neha` created the local account `temp-support`. |
| 09:01 | 8205 | [4732][add] | `neha` added it to Users. This group does not trigger either admin rule. |
| 09:04 | 8214 | [4732][add] | `ravi` added it to Administrators. SD102 flags the grant (medium). SD106 flags the four-minute interval since creation (high). |
| 09:19 | 8259 | [4733][remove] | `ravi` removed the account from Administrators. |
| 09:23 | 8271 | [4726][delete] | `neha` deleted the account. |

**How to verify the match.** Compare `System/Computer` and the full account security identifier (SID) in both events. Record 8201 calls it `TargetSid`. Record 8214 calls it `MemberSid`. In a group event, `TargetSid` identifies the group. The [built-in SIDs][sids] distinguish Administrators (`S-1-5-32-544`) from Users (`S-1-5-32-545`). Matching `SubjectUserName` would miss this sequence because the operators differ.

**Disposition.** The grant falls within SD106’s 30-minute window. The removal ends the observed membership after 15 minutes. Both earlier alerts remain relevant. A time-limited support ticket could explain the sequence. Check who approved the account and review activity during that interval before closing the case.

## OPS-03 · Why was the Security log cleared?

At 09:28, record 318 ([1102][clear]) identifies `kai` under `UserData/LogFileCleared/SubjectUserName`. SignalDesk uses the adjacent `SubjectUserSid` as the actor and records `kai` as the operator. This triggers SD105 (high). Check maintenance approvals and compare forwarded logs with the local timeline. The sample provides no evidence connecting this event to FIN-07.

[create]: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720
[add]: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732
[remove]: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4733
[delete]: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4726
[clear]: https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102
[sids]: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers
