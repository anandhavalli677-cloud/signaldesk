"""Command line entry point for SignalDesk."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

from .engine import analyze
from .report import render_html
from .windows import analyze_windows

SAMPLE = Path(__file__).resolve().parent.parent / "samples" / "shift.jsonl"


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", type=Path, default=SAMPLE,
                        help="Windows Security .xml or UTF-8 JSON Lines file (default: bundled synthetic shift)")
    parser.add_argument("--out", type=Path, default=Path("reports"),
                        help="directory for report.html and report.json")
    parser.add_argument("--fail-on", choices=["high", "medium"],
                        help="exit 1 if any alert meets or exceeds this priority")
    args = parser.parse_args(argv)
    html_path = args.out / "report.html"
    json_path = args.out / "report.json"
    try:
        if any(path.is_symlink() or (path.exists() and args.log.samefile(path))
               for path in (html_path, json_path)):
            parser.error("choose an output directory with separate, non-symlink report files")
        raw = args.log.read_bytes()
        is_xml = args.log.suffix.lower() == ".xml"
        if args.log.suffix.lower() == ".evtx":
            parser.error("export Windows events as XML first, see docs/windows.md")
        report = analyze_windows(raw) if is_xml else analyze(raw.decode("utf-8-sig").split("\n"))
        report["source"] = {
            "name": args.log.name,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "sample": args.log.resolve() in {SAMPLE, SAMPLE.with_name("windows.xml")},
        }
        html = render_html(report)
        args.out.mkdir(parents=True, exist_ok=True)
        html_path.write_text(html, encoding="utf-8", newline="\n")
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    except (OSError, ValueError) as exc:
        print(f"SignalDesk: {exc}", file=sys.stderr)
        return 2

    print(f"{len(report['events'])} events, {len(report['alerts'])} alerts, "
          f"{len(report['issues'])} rejected records, {report['duplicates']} duplicates")
    if is_xml:
        print(f"{report['ignored']} Windows records outside the supported scope")
    print(f"Open {html_path} in a browser. JSON: {json_path}")
    if not report["events"]:
        print("No valid events. Check the input and review the rejected records.", file=sys.stderr)
        return 2
    if args.fail_on:
        levels = {"high": 2, "medium": 1, "low": 0}
        if any(levels[a["severity"]] >= levels[args.fail_on] for a in report["alerts"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
