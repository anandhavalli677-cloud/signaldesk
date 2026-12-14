"""Monitor the local Windows Security log or a growing JSON Lines audit file."""

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from .engine import analyze
from .report import render_html
from .windows import analyze_windows
from .winlog import read_windows

MAX_BYTES = 8 * 1024 * 1024
MAX_LINES = 25_000
SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "shift.jsonl"


def snapshot(path: Path | None) -> dict:
    """Rebuild a bounded view so late arrivals and file rotations are visible."""
    pending = False
    if path is None:
        raw = read_windows()
        result = analyze_windows(raw)
        name = "Local Windows Security · last 60 min"
    else:
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES or raw.count(b"\n") > MAX_LINES:
            raise ValueError("Rotate the audit file at 8 MiB or 25,000 lines.")
        # A writer may be halfway through a UTF-8 character or JSON object.
        boundary = raw.rfind(b"\n") + 1
        pending = boundary < len(raw)
        raw = raw[:boundary]
        result = analyze(raw.decode("utf-8-sig").split("\n"))
        name = path.name
    result["source"] = {
        "name": name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sample": path is not None and path.resolve() == SAMPLE,
        "pending_line": pending,
    }
    return result


def alert_key(alert: dict) -> tuple:
    """Ordinal alert numbers can move when earlier events arrive or expire."""
    return alert["rule"], tuple(alert["evidence"])


def write_atomic(destination: Path, content: str) -> None:
    """Replace one complete file at a time, even while the browser reads it."""
    stream = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="\n", dir=destination.parent, delete=False
    )
    temporary = Path(stream.name)
    try:
        with stream:
            stream.write(content)
        os.replace(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)


def publish(out: Path, report: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    html = render_html(report)
    write_atomic(out / "live.json", json.dumps(report, indent=2) + "\n")
    write_atomic(out / "live.html", html)


def monitor(path: Path | None, out: Path, interval: int, once: bool) -> int:
    previous = set()
    last = None
    try:
        while True:
            report = snapshot(path)
            fresh = [a for a in report["alerts"] if alert_key(a) not in previous]
            stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
            report["monitor"] = {
                "checked": stamp, "interval": interval,
                "state": "snapshot" if once else "watching",
                "new_alerts": [a["id"] for a in fresh],
            }
            publish(out, report)
            if last is None:
                print(f"Open {out / 'live.html'} in a browser.", flush=True)
            last = report
            previous = {alert_key(a) for a in report["alerts"]}
            print(f"{stamp} | {len(report['events'])} events | {len(report['issues'])} rejected"
                  f" | {len(fresh)} new alerts", flush=True)
            for alert in fresh:
                print(f"  {alert['severity'].upper()} {alert['rule']} {alert['title']}", flush=True)
            if once:
                return 0
            time.sleep(interval)
    except KeyboardInterrupt:
        if last is not None:
            last["monitor"]["state"] = "stopped"
            publish(out, last)
        return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--windows", action="store_true", help="Read local Windows Security events")
    source.add_argument("--watch", type=Path, metavar="FILE", help="Read complete lines from a UTF-8 JSONL file")
    parser.add_argument("--out", type=Path, default=Path("reports"), help="Directory for live.html and live.json")
    parser.add_argument("--interval", type=int, default=5, help="Seconds between checks (1–300, default 5)")
    parser.add_argument("--once", action="store_true", help="Write one snapshot and exit")
    args = parser.parse_args(argv)
    if not 1 <= args.interval <= 300:
        parser.error("--interval must be between 1 and 300 seconds")
    try:
        if args.watch is not None and not args.watch.is_file():
            parser.error("--watch needs an existing regular file")
        for name in ("live.html", "live.json"):
            output = args.out / name
            if output.is_symlink() or (args.watch and output.exists() and args.watch.samefile(output)):
                parser.error("choose a separate directory for live reports without symlink outputs")
        return monitor(args.watch, args.out, args.interval, args.once)
    except (ValueError, OSError, RuntimeError) as exc:
        print(f"Monitoring stopped. {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
