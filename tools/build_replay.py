"""Build a self-contained walkthrough from the six bundled Windows records."""

import json
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from signaldesk.windows import analyze_windows


def minutes(first, last):
    start, end = (datetime.fromisoformat(e["time"].replace("Z", "+00:00")) for e in (first, last))
    return int((end - start).total_seconds() / 60)


def build():
    # These annotations describe a specific teaching case. Fail if the data changes
    # underneath them instead of showing a mismatched narrative.
    titles = {
        "8201": "Account created",
        "8205": "Added to Users",
        "8214": "Admin granted",
        "8259": "Admin removed",
        "8271": "Account deleted",
        "318": "Security log cleared",
    }
    source = ET.parse(ROOT / "samples/windows.xml").getroot()
    records = [e.findtext("{*}System/{*}EventRecordID") for e in source]
    if records != list(titles):
        raise ValueError("Review the Windows replay annotations for the changed sample")

    prefix = ET.Element("Events")
    frames = []
    state = None
    for node, record in zip(source, records):
        prefix.append(node)
        report = analyze_windows(ET.tostring(prefix))
        if report["issues"] or report["duplicates"]:
            raise ValueError(f"Unexpected Windows input problem around record {record}")

        events = {e["id"]: e for e in report["events"]}
        created = report["events"][0]
        meta = report["windows"]
        last = report["events"][-1]
        ignored = meta[last["id"]]["record_id"] != record
        if ignored != (record == "8205"):
            raise ValueError(f"Unexpected event filtering at record {record}")
        if ignored:
            operator = node.findtext("{*}EventData/{*}Data[@Name='SubjectUserName']")
        else:
            operator = meta[last["id"]]["operator"]
            if last["actor"] == created["actor"] and last["host"] == created["host"]:
                state = titles[record]

        rules = [a["rule"] for a in report["alerts"]]
        frame = {
            "record": record, "title": titles[record], "operator": operator,
            "host": node.findtext("{*}System/{*}Computer"),
            "time": node.find("{*}System/{*}TimeCreated").get("SystemTime")[11:16],
            "event": node.findtext("{*}System/{*}EventID"),
            "status": state, "alerts": len(rules), "ignored": ignored,
            "new": rules[frames[-1]["alerts"] if frames else 0:],
        }
        for grant_id, review in report["access_review"].items():
            grant = events[grant_id]
            frame["granted"] = grant["time"][11:16]
            frame["delay"] = minutes(created, grant)
            if review["end_id"]:
                end = events[review["end_id"]]
                frame["removed"] = end["time"][11:16]
                frame["duration"] = minutes(grant, end)
        frames.append(frame)

    payload = {"account": created["target"], "date": created["time"][:10], "frames": frames}
    template = (ROOT / "tools/replay.html").read_text(encoding="utf-8")
    data = json.dumps(payload, separators=(",", ":")).replace("<", r"\u003c")
    result = template.replace("<!-- REPLAY -->", data)
    (ROOT / "demo/replay.html").write_text(result, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    build()
