"""Exercise the public CLI and both reports end-to-end, using temporary output."""

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


class CliTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.base = Path(work.name)
        self.out = self.base / "reports"
        self.log = self.base / "input.jsonl"

    def invoke(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-B", "-m", "signaldesk", "--out", self.out, *args],
            cwd=ROOT, capture_output=True, text=True, timeout=15,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stderr)
        return result

    def read_report(self, source):
        report = json.loads((self.out / "report.json").read_text(encoding="utf-8"))
        html = (self.out / "report.html").read_text(encoding="utf-8")
        data = re.search(r'<script type="application/json" id="data">(.*?)</script>', html, re.S)
        self.assertIsNotNone(data)
        self.assertEqual(json.loads(data.group(1)), report)
        self.assertEqual(report["source"]["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual(report["source"]["name"], source.name)
        self.assertNotIn(str(self.base), html)
        return report

    def test_default_shift(self):
        self.invoke()
        report = self.read_report(SAMPLES / "shift.jsonl")
        self.assertTrue(report["source"]["sample"])
        self.assertEqual(len(report["events"]), 60)
        self.assertEqual([a["rule"] for a in report["alerts"]],
                         ["SD102", "SD103", "SD101", "SD104", "SD102", "SD101"])
        self.assertEqual(report["alerts"][1]["evidence"], ["EV-012", "EV-019"])
        self.assertEqual(report["alerts"][3]["evidence"],
                         ["EV-033", "EV-034", "EV-036", "EV-038", "EV-039"])

    def test_windows_sample_preserves_source_records(self):
        source = SAMPLES / "windows.xml"
        self.invoke(source, "--fail-on", "high", expected=1)
        report = self.read_report(source)
        self.assertTrue(report["source"]["sample"])
        self.assertEqual(len(report["events"]), 5)
        self.assertEqual(report["ignored"], 1)
        self.assertEqual([a["rule"] for a in report["alerts"]], ["SD102", "SD106", "SD105"])
        records = [report["windows"][key] for key in report["alerts"][1]["evidence"]]
        self.assertEqual([r["record_id"] for r in records], ["8201", "8214"])
        self.assertEqual([r["operator"] for r in records], ["neha", "ravi"])

    def test_mixed_input_deduplicated_and_escaped_once(self):
        value = 'R&D <draft> "தமிழ்" </script>'
        event = json.dumps({"id": "a", "action": "file.opened", "target": value,
                            "time": "2026-06-10T11:00:00Z", "host": "pc", "actor": "me"},
                           ensure_ascii=False)
        self.log.write_bytes(f"{event}\r\ninvalid record\r\n{event}".encode("utf-8-sig"))
        self.invoke(self.log)
        report = self.read_report(self.log)
        self.assertFalse(report["source"]["sample"])
        self.assertEqual(report["duplicates"], 1)
        self.assertEqual([i["line"] for i in report["issues"]], [2])
        self.assertEqual([e["target"] for e in report["events"]], [value])
        html = (self.out / "report.html").read_text(encoding="utf-8")
        self.assertNotIn("<draft>", html)
        self.assertNotIn("invalid record", html)

    def test_no_valid_events_writes_diagnostics(self):
        self.log.write_bytes(b"{}\n")
        self.invoke(self.log, "--fail-on", "medium", expected=2)
        report = self.read_report(self.log)
        self.assertEqual(report["events"], [])
        self.assertEqual(len(report["issues"]), 1)

    def test_missing_or_malformed_xml(self):
        source = self.base / "missing.xml"
        self.invoke(source, expected=2)
        source.write_bytes(b"<Events>")
        self.invoke(source, expected=2)
        self.assertFalse((self.out / "report.json").exists())

    def test_input_cannot_be_its_own_output(self):
        self.out.mkdir()
        for name in ("report.html", "report.json"):
            with self.subTest(name=name):
                source = self.out / name
                source.write_bytes(b"original input")
                self.invoke(source, expected=2)
                self.assertEqual(source.read_bytes(), b"original input")

    def test_medium_only_trips_medium_threshold(self):
        self.log.write_text(json.dumps({
            "id": "a", "time": "2026-06-10T11:00:00Z", "host": "pc", "actor": "me",
            "action": "role.granted", "target": "admin",
        }), encoding="utf-8")
        self.invoke(self.log, "--fail-on", "high")
        self.invoke(self.log, "--fail-on", "medium", expected=1)
        self.assertEqual(self.read_report(self.log)["alerts"][0]["severity"], "medium")


if __name__ == "__main__":
    unittest.main()
