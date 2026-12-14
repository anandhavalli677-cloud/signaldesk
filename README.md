# SignalDesk

**Which new Windows accounts received local administrator access, and was it removed?** SignalDesk reads an exported Security log, connects the account and group records, and builds an offline report with the original record numbers. It also accepts JSON Lines audit logs.

In the [Windows investigation](docs/windows.md), one operator creates an account and another grants it admin access four minutes later. The membership ends after 15 minutes. Matching operator names would miss the connection.

## Run the demo

Download the repository ZIP, extract it and open [demo/windows.html](demo/windows.html) in a browser. Select **New account granted admin access**, then **View related events** to follow the account from creation to deletion.

To regenerate the report, open PowerShell in the extracted folder and run these commands with Python 3.10 or newer.

```powershell
py -m signaldesk samples/windows.xml --out reports/windows
Start-Process .\reports\windows\report.html
```

On Linux and macOS use `python3` in place of `py`. No packages, cloud services or account credentials are required. Both samples are synthetic. Reports include account names and evidence, so keep real reports private.

## Second investigation

Run `py -m signaldesk` for a [one-hour audit trail](docs/investigation.md) with 60 events and six alerts. Open `reports/report.html` or [demo/shift.html](demo/shift.html). Check why one export triggers an alert while a second export does not.

Run `py -m unittest discover -v` to test the engine, XML importer and CLI.
