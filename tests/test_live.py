"""Exercise changing input and monitor output with no network or system logs."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from signaldesk import live

ROOT = Path(__file__).resolve().parents[1]


def event(number, action, target="admin"):
    return (json.dumps({
        "id": f"event-{number}", "actor": "support", "host": "desk-07",
        "action": action, "target": target, "time": f"2026-01-21T00:0{number}:00Z",
    }, ensure_ascii=False) + "\n").encode()


class MonitorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.out = Path(temp.name)
        self.path = self.out / "feed.jsonl"
        self.path.touch()
        self.args = ["--watch", str(self.path), "--out", str(self.out)]

    def read_report(self):
        return json.loads((self.out / "live.json").read_text(encoding="utf-8"))

    def test_growing_file_late_arrival_and_clean_shutdown(self):
        grant = event(4, "role.granted")
        self.path.write_bytes(grant)
        snapshots = []

        def update(seconds):
            self.assertEqual(seconds, 5)
            snapshots.append(self.read_report())
            if len(snapshots) == 1:
                with self.path.open("ab") as stream:
                    # Original grant moves from SD-001 to SD-002 on this poll.
                    stream.write(event(1, "account.created", "temp"))
                    stream.write(event(2, "audit.cleared", "security"))
            elif len(snapshots) == 3:
                self.path.write_bytes(event(5, "file.read", "report.csv"))
            elif len(snapshots) == 4:
                raise KeyboardInterrupt

        with patch.object(live.time, "sleep", side_effect=update), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(live.main(self.args), 0)
        self.assertEqual([s["monitor"]["new_alerts"] for s in snapshots],
                         [["SD-001"], ["SD-001", "SD-003"], [], []])
        self.assertEqual(len(snapshots[-1]["events"]), 1)
        self.assertEqual(self.read_report()["monitor"]["state"], "stopped")

    def test_partial_utf8_and_unterminated_record_wait_for_newline(self):
        row = event(1, "file.read", "résumé")
        for size in (row.index(b"\xc3") + 1, len(row) - 1):
            self.path.write_bytes(row[:size])
            report = live.snapshot(self.path)
            self.assertTrue(report["source"]["pending_line"])
            self.assertEqual(report["issues"], [])
            self.assertEqual(report["events"], [])
        self.path.write_bytes(row)
        self.assertEqual(live.snapshot(self.path)["events"][0]["target"], "résumé")

    def test_windows_snapshot_uses_source_context(self):
        xml = (ROOT / "samples" / "windows.xml").read_bytes()
        with patch.object(live, "read_windows", return_value=xml), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(live.main(["--windows", "--once", "--out", str(self.out)]), 0)
        report = self.read_report()
        self.assertEqual(report["monitor"]["state"], "snapshot")
        self.assertEqual(report["monitor"]["new_alerts"], ["SD-001", "SD-002", "SD-003"])
        grant = report["alerts"][1]["evidence"][-1]
        self.assertEqual(report["access_review"][grant]["status"], "Membership removed")
        self.assertIn("Refresh paused", (self.out / "live.html").read_text(encoding="utf-8"))

    def test_failed_read_never_replaces_a_good_snapshot(self):
        with contextlib.redirect_stdout(io.StringIO()):
            live.main(self.args + ["--once"])
        original = self.read_report()
        with patch.object(live, "read_windows", side_effect=RuntimeError("Denied")), \
                contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(live.main(["--windows", "--once", "--out", str(self.out)]), 2)
        self.assertEqual(self.read_report(), original)

    def test_output_alias_and_invalid_intervals(self):
        alias = self.out / "live.json"
        alias.write_bytes(b"keep")
        for args in [["--watch", str(alias), "--out", str(self.out)],
                     self.args + ["--interval", "0"], self.args + ["--interval", "301"]]:
            with self.assertRaises(SystemExit) as error, contextlib.redirect_stderr(io.StringIO()):
                live.main(args)
            self.assertEqual(error.exception.code, 2)
        self.assertEqual(alias.read_bytes(), b"keep")

    def test_limits_and_failed_replacement(self):
        self.path.write_bytes(b"abc\n")
        with patch.object(live, "MAX_BYTES", 2), self.assertRaises(ValueError):
            live.snapshot(self.path)
        with patch.object(live, "MAX_LINES", 0), self.assertRaises(ValueError):
            live.snapshot(self.path)
        with patch.object(live.os, "replace", side_effect=OSError), self.assertRaises(OSError):
            live.write_atomic(self.path, "new")
        self.assertEqual(self.path.read_bytes(), b"abc\n")
        self.assertEqual(list(self.out.iterdir()), [self.path])
