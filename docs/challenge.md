# SOC practical task · Was temporary access removed?

An IT support team says it created a temporary local account for a workstation repair. The shift supervisor needs a decision before closing the ticket. A second report mentions a cleared audit log. Your job is to establish what the records actually show.

## Evidence

Use only the [synthetic Windows export](../samples/windows.xml). You can inspect the XML directly or open `demo/windows.html` from the downloaded ZIP. All times are UTC.

## Your handover

Write a short incident note answering these questions. Include a record number for each observation.

1. Which computer and account received admin access? Who created the account, and who granted the access?
2. Which group change should be excluded from the admin timeline? Explain how you identified the group without relying on its display name.
3. How long after creation did the grant occur? How long did the observed membership last?
4. Does the log clear belong to this workstation? What evidence would you need before linking it to the account change?
5. Can the ticket be closed? Separate confirmed facts from the approval and activity records you still need.

## Engineering checks

A correct implementation should join the recipient across different operators, avoid combining records from different computers, handle events arriving out of order and report whether a later removal appears. A missing removal means the export is incomplete for this question. Verify current membership separately.

Run `python -m unittest tests.test_windows -v` from the project root to exercise these cases. Compare your note with the [worked investigation](windows.md).
