"""Read a bounded snapshot of the local Windows Security log."""

import os
from pathlib import Path
import subprocess
import sys


# Get-WinEvent returns newest first. Apply the cap before sorting, then use
# record numbers to order events sharing a timestamp. No input is interpolated.
_QUERY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$now = Get-Date
$filter = @{
    LogName = 'Security'
    Id = 4720, 4726, 4732, 4733, 1102
    StartTime = $now.AddMinutes(-60)
    EndTime = $now
}
try {
    $events = Get-WinEvent -FilterHashtable $filter -MaxEvents 5000
} catch {
    if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'NoMatchingEventsFound') {
        exit 1
    }
    $events = @()
}
[Console]::Write('<Events>')
$events | Sort-Object TimeCreated, RecordId | ForEach-Object {
    [Console]::Write($_.ToXml())
}
[Console]::Write('</Events>')
"""


def read_windows() -> bytes:
    """Get up to 5,000 matching events from the last hour as UTF-8 XML."""
    if sys.platform != "win32":
        raise RuntimeError("Local Security log monitoring requires Windows. Use a saved XML export instead.")

    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    executable = root / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    try:
        result = subprocess.run(
            [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _QUERY],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Security log query exceeded 30 seconds. Retry or use a saved export.") from None
    except OSError:
        raise RuntimeError("Cannot launch Windows PowerShell. Check availability or use a saved export.") from None

    if result.returncode:
        raise RuntimeError("Cannot read the local Security log. Check read permissions or use a saved export.")
    if not result.stdout.startswith(b"<Events>") or not result.stdout.endswith(b"</Events>"):
        raise RuntimeError("Incomplete Security log output. Retry or use a saved export.")
    return result.stdout
