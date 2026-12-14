"""Synthetic Windows exports. No machine privileges or real user data required."""

import unittest

from signaldesk.windows import analyze_windows

ADMIN = "S-1-5-32-544"
ACCOUNT = "S-1-5-21-123-432-1001"
OPERATOR = "S-1-5-21-123-432-1002"


def event(code, number, *, host="LAB-02", sid=ACCOUNT, group=ADMIN, name="tester"):
    provider = "Microsoft-Windows-Security-Auditing"
    data = f"""<EventData>
      <Data Name="SubjectUserSid">{OPERATOR}</Data>
      <Data Name="SubjectUserName">tech</Data>
      <Data Name="MemberSid">{sid}</Data>
      <Data Name="TargetUserName">{name}</Data>
      <Data Name="TargetSid">{group if code in (4732, 4733) else sid}</Data>
    </EventData>"""
    if code == 1102:
        provider = "Microsoft-Windows-Eventlog"
        data = f"""<UserData>
          <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
            <SubjectUserSid>{OPERATOR}</SubjectUserSid>
          </LogFileCleared>
        </UserData>"""
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
      <System><Provider Name="{provider}"/><Channel>Security</Channel>
        <EventID>{code}</EventID><EventRecordID>{number}</EventRecordID>
        <TimeCreated SystemTime="2026-06-01T12:{number:02d}:00.123456700Z"/>
        <Computer>{host}</Computer>
      </System>{data}
    </Event>"""


def batch(*items):
    return ("<Events>" + "".join(items) + "</Events>").encode()


class WindowsTests(unittest.TestCase):
    def test_reverse_order_and_case_follow_recipient_not_operator(self):
        grant = event(4732, 12, host="lab-02", name="Administratoren")
        report = analyze_windows(batch(grant, event(4720, 2, sid=ACCOUNT.lower()), grant))
        self.assertEqual([a["rule"] for a in report["alerts"]], ["SD102", "SD106"])
        self.assertEqual(report["duplicates"], 1)
        self.assertEqual(report["issues"], [])
        first, second = report["events"]
        self.assertEqual(first["time"], "2026-06-01T12:02:00Z")
        self.assertEqual(second["actor"], ACCOUNT)
        self.assertEqual(report["alerts"][1]["evidence"], [first["id"], second["id"]])
        self.assertEqual(report["windows"][second["id"]],
                         {"event_id": "4732", "record_id": "12", "operator": "tech"})

    def test_other_groups_providers_and_channels_are_ignored(self):
        report = analyze_windows(batch(
            event(4732, 1, group="S-1-5-32-545", name="Administrators"),
            event(4732, 2).replace("Microsoft-Windows-Security-Auditing", "Other"),
            event(1102, 3).replace(">Security<", ">Other<"),
            event(4624, 4),
        ))
        self.assertEqual(report["ignored"], 4)
        self.assertEqual(report["events"], [])
        self.assertEqual(report["issues"], [])

    def test_clear_single_event_encodings_and_operator_fallback(self):
        for encoding in ("utf-8-sig", "utf-16"):
            with self.subTest(encoding=encoding):
                report = analyze_windows(event(1102, 1).encode(encoding))
                self.assertEqual(report["alerts"][0]["rule"], "SD105")
                key = report["events"][0]["id"]
                self.assertEqual(report["windows"][key]["operator"], OPERATOR)

    def test_deletion_revocation_and_host_or_sid_mismatch(self):
        report = analyze_windows(batch(
            event(4720, 1), event(4732, 2, host="other"),
            event(4732, 3, sid=OPERATOR), event(4726, 4),
            event(4732, 5), event(4733, 6),
        ))
        self.assertEqual([a["rule"] for a in report["alerts"]], ["SD102"] * 3)
        self.assertEqual(report["events"][-1]["action"], "role.revoked")

    def test_event_ordinals_and_record_reuse(self):
        report = analyze_windows(batch(
            event(4624, 1), event(4732, 2, sid="-"),
            event(4720, 3, name=""), event(4720, 3),
            event(4732, 4).replace(">4</EventRecordID>", ">3</EventRecordID>"),
        ))
        self.assertEqual([issue["line"] for issue in report["issues"]], [2, 3])
        self.assertEqual(len(report["windows"]), 2)
        self.assertEqual(report["duplicates"], 0)

    def test_grant_followup_is_scoped_and_preserves_uncertainty(self):
        report = analyze_windows(batch(
            event(4732, 1), event(4733, 2, host="other"), event(4733, 3),
            event(4732, 4), event(4726, 5), event(4732, 6),
            event(4733, 7, sid=OPERATOR),
        ))
        ids = [e["id"] for e in report["events"]]
        review = report["access_review"]
        self.assertEqual(review[ids[0]], {"status": "Membership removed", "end_id": ids[2]})
        self.assertEqual(review[ids[3]], {"status": "Account deleted", "end_id": ids[4]})
        self.assertEqual(review[ids[5]], {"status": "No removal observed", "end_id": None})

    def test_invalid_xml_and_declarations(self):
        for text in ["<Event", "<Unrelated/>", '<!DOCTYPE Events><Events/>',
                     '<!DOCTYPE Events [<!ENTITY note "text">]><Events>&note;</Events>']:
            with self.subTest(text=text), self.assertRaises(ValueError):
                analyze_windows(text.encode("utf-16"))


if __name__ == "__main__":
    unittest.main()
