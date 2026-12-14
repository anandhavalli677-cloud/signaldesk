"""Test the local reader without accessing the machine's Security log."""

import subprocess
import sys
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from signaldesk import winlog
from signaldesk.windows import analyze_windows


class ReaderTests(unittest.TestCase):
    @patch.object(sys, "platform", "linux")
    @patch.object(subprocess, "run")
    def test_other_platforms_do_not_launch_a_process(self, run):
        with self.assertRaisesRegex(RuntimeError, "requires Windows"):
            winlog.read_windows()
        run.assert_not_called()

    @patch.object(sys, "platform", "win32")
    @patch.object(subprocess, "run")
    def test_empty_snapshot_is_distinct_from_failure(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, b"<Events></Events>")
        self.assertEqual(analyze_windows(winlog.read_windows())["events"], [])
        command = run.call_args.args[0]
        self.assertIn("-NonInteractive", command)
        self.assertIn("-NoProfile", command)
        self.assertNotIn("-ComputerName", command[-1])
        self.assertEqual(run.call_args.kwargs["timeout"], 30)

    @patch.object(sys, "platform", "win32")
    @patch.object(subprocess, "run")
    def test_sanitized_failures(self, run):
        for outcome, reason in [
            (subprocess.TimeoutExpired("private", 30), "30 seconds"),
            (OSError("private"), "PowerShell"),
            (subprocess.CompletedProcess([], 1, b"private"), "read permissions"),
            (subprocess.CompletedProcess([], 0, b"<Events>private"), "Incomplete"),
        ]:
            with self.subTest(reason=reason):
                run.side_effect = [outcome]
                with self.assertRaisesRegex(RuntimeError, reason) as error:
                    winlog.read_windows()
                self.assertNotIn("private", str(error.exception))


@unittest.skipUnless(sys.platform == "win32", "requires Windows PowerShell")
class PowerShellTests(unittest.TestCase):
    """Run the actual query script with a synthetic replacement for Get-WinEvent."""

    def read_with_stub(self, body):
        stub = "function Get-WinEvent { param($FilterHashtable, $MaxEvents)\n" + body + "\n}\n"
        with patch.object(winlog, "_QUERY", stub + winlog._QUERY):
            return winlog.read_windows()

    def test_scope_order_and_utf8(self):
        raw = self.read_with_stub(r"""
            $span = $FilterHashtable.EndTime - $FilterHashtable.StartTime
            if ($span.TotalMinutes -ne 60 -or $MaxEvents -ne 5000 -or
                $FilterHashtable.LogName -ne 'Security' -or
                ($FilterHashtable.Id -join ',') -ne '4720,4726,4732,4733,1102') {
                throw 'Unexpected filter'
            }
            foreach ($id in 10, 2, 11) {
                $row = [pscustomobject]@{RecordId = $id; TimeCreated = [int]($id -ne 11)}
                Add-Member -InputObject $row -MemberType ScriptMethod -Name ToXml -Value {
                    '<Event>' + [char]0x03A9 + $this.RecordId + '</Event>'
                }
                $row
            }
        """)
        root = ElementTree.fromstring(raw.decode("utf-8"))
        self.assertEqual([event.text for event in root], ["Ω11", "Ω2", "Ω10"])

    def test_empty_and_denied_are_distinct(self):
        raw = self.read_with_stub("Write-Error -ErrorId NoMatchingEventsFound -Message 'Empty'")
        self.assertEqual(raw, b"<Events></Events>")
        with self.assertRaisesRegex(RuntimeError, "permissions"):
            self.read_with_stub("Write-Error -ErrorId AccessDenied -Message 'Denied'")


if __name__ == "__main__":
    unittest.main()
