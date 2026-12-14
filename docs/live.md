# Live monitoring

A service desk needs to know when a new account receives local admin rights and whether a later event removes them. The monitor rechecks a short history so it can connect records that arrive out of order. It runs locally with Python 3.10 or newer, using the standard library.

## See the investigation in 15 seconds

Open **demo/replay.html** from the extracted repository. The replay advances every three seconds and supports pause, next and restart. Its six frames come from analysing successive prefixes of the [synthetic Windows export](../samples/windows.xml). This works offline without Python or access to system logs.

At record 8214, two rules flag the same grant. The recipient account was created four minutes earlier by another operator. At record 8259, the observed membership ends after 15 minutes. The final log clear occurred on a different computer. [Review the case](windows.md) for the evidence and open questions.

## Watch the Windows Security log

From the extracted project folder, run this in PowerShell on a Windows computer where you have permission to read Security events.

```powershell
py -m signaldesk.live --windows --interval 5
```

Leave that terminal running. Open **reports/live.html** in your browser when the first successful check completes. The dashboard shows when it last checked, the number of alerts new to this snapshot and the evidence for each alert. Selecting a row, searching or using **Pause** freezes the view. **Resume** loads the latest report. Collection continues while the browser is paused. Use Ctrl+C in the terminal to stop.

The reader uses Windows PowerShell and the same five event IDs as the [XML importer](windows.md). It requests the newest 5,000 matching events from the previous 60 minutes. A cap warning means older evidence might be missing. A query timeout or read failure stops collection with an error. A successful query with no matching events produces an empty report.

## Watch a growing JSON Lines file

For a cross-platform demonstration, use Python to create a temporary copy of the sample in the project folder. Use `python3` in place of `py` on Linux or macOS. Run the following from the project root. The first command uses exclusive creation to protect any existing file.

```powershell
py -c "from pathlib import Path; Path('practice.jsonl').open('xb').writelines(Path('samples/shift.jsonl').read_bytes().splitlines(True)[:12])"
py -m signaldesk.live --watch practice.jsonl --interval 2
```

Open **reports/live.html**. In a second terminal, from the same folder, append the next seven sample records once.

```powershell
py -c "from pathlib import Path; Path('practice.jsonl').open('ab').writelines(Path('samples/shift.jsonl').read_bytes().splitlines(True)[12:19])"
```

The event count moves from 12 to 19. The original grant triggers SD102. The newly appended export triggers SD103. The next unchanged poll prints zero new alerts. Open **View related events** to inspect the account history.

For an application log, use the [six-field JSON Lines schema](../README.md#second-case--finance-export). Terminate each record with a newline. A partial final record waits for the writer to finish. The monitor rereads the current file, including after replacement. Rotate before 8 MiB or 25,000 lines. Earlier files are outside its view, so a rotation can split an investigation.

## Interpreting the results

- **Time** is in UTC. Five seconds is the default pause between completed checks. Query time, file size and browser refresh affect the visible delay.
- **New** means a rule and ordered evidence IDs were absent from the preceding successful poll. The first check includes every matching alert. Restarting clears this in-memory comparison. Use unique IDs across file rotations.
- **No removal observed** means a removal is absent from the available records. Confirm current access with the system owner. An alert alone cannot establish misuse.
- **Reports** are local snapshots. The monitor replaces `live.html` and `live.json` individually using temporary files. Each contains the check time and SHA-256 of the source XML or complete JSONL bytes. An old page stops automatic refresh and displays a stale warning. Keep reports private.
- **Options** include `--out DIRECTORY`, `--interval 1` through `--interval 300`, and `--once` for a single read. The monitor exits with code 2 on input, collection or output errors. It never changes permissions, sends alerts to outside services or installs a background service.

## Test coverage

Run `python -m unittest discover -v`. Tests exercise file growth, split UTF-8 characters, late arrivals, stable alert matching, output replacement, read errors and shutdown. The Windows CI job executes PowerShell with a synthetic event source. The Chrome job tests the replay controls and pauses auto-refresh while reviewing evidence. Local production log access and retention depend on the Windows environment.
