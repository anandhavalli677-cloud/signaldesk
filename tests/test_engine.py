"""Rule and parser tests using small, synthetic audit trails."""

import json
import unittest

from signaldesk.engine import analyze


def record(event_id, minute=0, action="file.read", target="report.csv", **overrides):
    fields = {
        "id": event_id,
        "time": f"2026-06-01T09:{minute:02d}:00Z",
        "actor": "analyst",
        "host": "files-01",
        "action": action,
        "target": target,
    }
    fields.update(overrides)
    return json.dumps(fields)


def delete(minute, filename, **overrides):
    return record(f"d{minute}", minute, "file.deleted", filename, **overrides)


class InputTests(unittest.TestCase):
    def test_empty_input(self):
        self.assertEqual(analyze([" ", "\n"]), {
            "events": [], "alerts": [], "issues": [], "duplicates": 0,
        })

    def test_bad_rows_are_isolated_and_do_not_echo_raw_values(self):
        bad_rows = [
            "broken input", "null", "[]", "{}",
            record("a", host="\n"), record("b", actor=" "),
            record("c", target=1), record("d", target="x" * 257),
            record("e", time="2026-06-01T10:00:00"),
            record("f", time="2026-02-30T02:00:00Z"),
            record("g", time="0001-01-01T00:00:00+05:30"),
            record("h", time="do not echo"),
        ]
        report = analyze(iter(["", *bad_rows, record("a", extra="do not echo")]))
        self.assertEqual([i["line"] for i in report["issues"]], list(range(2, len(bad_rows) + 2)))
        self.assertEqual(len(report["events"]), 1)
        self.assertNotIn("do not echo", json.dumps(report))

    def test_deduplicate_before_sorting_and_convert_offsets(self):
        report = analyze([
            record("b", 5),
            record("b", 0, "audit.disabled"),
            record("a", time="2026-06-01T14:30:01.5+05:30"),
        ])
        self.assertEqual(report["duplicates"], 1)
        self.assertEqual([e["id"] for e in report["events"]], ["a", "b"])
        self.assertEqual(report["events"][0]["time"], "2026-06-01T09:00:01Z")
        self.assertEqual(report["alerts"], [])


class RuleTests(unittest.TestCase):
    def test_clear_is_distinct_from_disabling_logging(self):
        alerts = analyze([record("1102", 1, "audit.cleared", "Security")])["alerts"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual((alerts[0]["rule"], alerts[0]["severity"]), ("SD105", "high"))
        self.assertEqual(alerts[0]["summary"], "analyst cleared Security on files-01.")
        self.assertEqual(alerts[0]["evidence"], ["1102"])

    def test_first_new_admin_grant_at_boundary_emits_both_rules(self):
        sid = "S-1-5-21-101-202-303-1001"
        alerts = analyze([
            record("first", 30, "role.granted", "admin", actor=sid),
            record("created", 0, "account.created", "trainee", actor=sid),
            record("revoke", 30, "role.revoked", "admin", actor=sid),
            record("again", 30, "role.granted", "admin", actor=sid),
        ])["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["SD102", "SD106", "SD102"])
        self.assertEqual(alerts[1]["severity"], "high")
        self.assertEqual(alerts[1]["evidence"], ["created", "first"])

    def test_new_admin_requires_matching_account_host_and_time(self):
        alerts = analyze([
            record("new", 0, "account.created"),
            record("a", 1, "role.granted", "admin", host="other"),
            record("b", 2, "role.granted", "admin", actor="other"),
            record("c", 3, "role.granted", "reader"),
            record("d", action="role.granted", target="admin",
                   time="2026-06-01T09:30:00.000001Z"),
        ])["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["SD102"] * 3)

    def test_account_lifecycle_resets_correlations(self):
        alerts = analyze([
            record("a", 0, "account.created"),
            record("b", 1, "account.deleted"),
            record("c", 2, "role.granted", "admin"),
            record("d", 3, "account.deleted"),
            record("e", 4, "data.exported"),
            record("f", 5, "account.created"),
            record("g", 6, "account.created"),
            record("h", 7, "role.granted", "admin"),
            record("i", 8, "account.created"),
            record("j", 9, "data.exported"),
        ])["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["SD102", "SD102", "SD106"])
        self.assertEqual(alerts[-1]["evidence"], ["g", "h"])

    def test_each_logging_change_has_one_alert_and_its_own_evidence(self):
        alerts = analyze([record(i, action="audit.disabled") for i in ("a", "b")])["alerts"]
        self.assertEqual([a["id"] for a in alerts], ["SD-001", "SD-002"])
        self.assertEqual([a["evidence"] for a in alerts], [["a"], ["b"]])
        for alert in alerts:
            self.assertEqual((alert["rule"], alert["severity"]), ("SD101", "high"))

    def test_export_boundary_uses_exact_time_and_latest_grant(self):
        alerts = analyze([
            record("within", 16, "data.exported"),
            record("late", action="data.exported", time="2026-06-01T09:16:00.000001Z"),
            record("old", 0, "role.granted", "admin"),
            record("new", 1, "role.granted", "admin"),
        ])["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["SD102", "SD102", "SD103"])
        self.assertEqual(alerts[-1]["evidence"], ["new", "within"])

    def test_equal_time_follows_source_order(self):
        alerts = analyze([
            record("a", action="data.exported"),
            record("b", action="role.granted", target="admin"),
            record("c", action="data.exported"),
        ])["alerts"]
        self.assertEqual([a["evidence"] for a in alerts], [["b"], ["b", "c"]])

    def test_export_requires_same_actor_host_and_unrevoked_admin_role(self):
        alerts = analyze([
            record("a", 0, "role.granted", "reader"),
            record("b", 1, "data.exported"),
            record("c", 2, "role.granted", "admin"),
            record("d", 3, "data.exported", actor="other"),
            record("e", 4, "data.exported", host="files-02"),
            record("f", 5, "role.revoked", "admin"),
            record("g", 6, "data.exported"),
        ])["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["SD102"])

    def test_deletion_window_uses_latest_event_per_target(self):
        alerts = analyze([
            delete(0, "a"), delete(1, "b"), delete(2, "a"),
            delete(3, "c"), delete(4, "d"), delete(6, "e"),
        ])["alerts"]
        self.assertEqual([a["rule"] for a in alerts], ["SD104"])
        self.assertEqual(alerts[0]["evidence"], ["d1", "d2", "d3", "d4", "d6"])

    def test_deletions_do_not_combine_unrelated_activity(self):
        alerts = analyze([
            delete(0, "a"), delete(1, "b"), delete(2, "c"), delete(3, "d"),
            delete(4, "e", actor="other"), delete(5, "f", host="files-02"),
            delete(6, "g"),
        ])["alerts"]
        self.assertEqual(alerts, [])

    def test_deletion_burst_rearms_only_after_count_drops_below_five(self):
        alerts = analyze([delete(i, str(i)) for i in (0, 1, 2, 3, 4, 5, 6, 8)])["alerts"]
        self.assertEqual([a["evidence"] for a in alerts], [
            ["d0", "d1", "d2", "d3", "d4"],
            ["d3", "d4", "d5", "d6", "d8"],
        ])


if __name__ == "__main__":
    unittest.main()
