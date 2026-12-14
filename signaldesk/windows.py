"""Read exported Windows Security events without requiring Windows or a live host."""

import hashlib
import json
import re
import xml.etree.ElementTree as ET

from .engine import analyze

ADMIN_GROUP = "S-1-5-32-544"
ACTIONS = {
    "4720": "account.created",
    "4726": "account.deleted",
    "4732": "role.granted",
    "4733": "role.revoked",
    "1102": "audit.cleared",
}


def _events(raw: bytes) -> list[ET.Element]:
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    try:
        xml = raw.decode(encoding)
    except UnicodeError:
        raise ValueError("Expected UTF-8 or BOM-marked UTF-16 Windows XML") from None
    # Decode first, so a UTF-16 document cannot hide declarations behind NULs.
    if "\x00" in xml or "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("Windows XML must not contain NULs, DTDs or entity declarations")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed Windows XML at line {exc.position[0]}") from None

    name = root.tag.rsplit("}", 1)[-1]
    if name == "Event":
        return [root]
    if name == "Events":
        return root.findall("{*}Event")
    raise ValueError("Expected an Event or Events XML root")


def _sid(value: str) -> str:
    sid = value.strip().upper()
    if not re.fullmatch(r"S-1-[0-9]+(?:-[0-9]+)+", sid):
        raise ValueError("Missing or invalid security identifier (SID)")
    return sid


def _convert(node: ET.Element) -> tuple[dict, dict] | None:
    system = node.find("{*}System")
    if system is None:
        raise ValueError("Missing System element")
    code = system.findtext("{*}EventID", "").strip()
    if not code.isascii() or not code.isdigit():
        raise ValueError("Missing or invalid EventID")
    if code not in ACTIONS:
        return None

    provider = system.find("{*}Provider")
    expected = ("Microsoft-Windows-Eventlog" if code == "1102"
                else "Microsoft-Windows-Security-Auditing")
    if provider is None or not system.findtext("{*}Channel"):
        raise ValueError("Missing provider or channel")
    if (provider.get("Name", "").casefold() != expected.casefold()
            or system.findtext("{*}Channel").strip().casefold() != "security"):
        return None

    if code == "1102":
        # The Eventlog provider uses a second namespace inside UserData.
        fields = {item.tag.rsplit("}", 1)[-1]: (item.text or "").strip()
                  for item in node.findall("{*}UserData/{*}LogFileCleared/*")}
        actor = _sid(fields.get("SubjectUserSid", ""))
        target = "Security log"
    else:
        fields = {item.get("Name"): (item.text or "").strip()
                  for item in node.findall("{*}EventData/{*}Data")}
        target_sid = _sid(fields.get("TargetSid", ""))
        if code in {"4732", "4733"}:
            if target_sid != ADMIN_GROUP:
                return None
            # The operator may add someone else. Correlate the actual member.
            actor = _sid(fields.get("MemberSid", ""))
            target = "admin"
        else:
            actor = target_sid
            target = fields.get("TargetUserName", "")

    host = system.findtext("{*}Computer", "").strip().lower()
    record = system.findtext("{*}EventRecordID", "").strip()
    created = system.find("{*}TimeCreated")
    if not re.fullmatch(r"[0-9]+", record) or created is None:
        raise ValueError("Missing time or invalid EventRecordID")
    timestamp = created.get("SystemTime", "").strip()
    # Record numbers can recur after a clear. Preserve the original precision in
    # the identity, although Python datetime accepts only six fractional digits.
    identity = f"{host}\0{record}\0{timestamp}".encode()
    event = {
        "id": "WIN-" + hashlib.sha256(identity).hexdigest()[:24],
        "time": re.sub(r"(\.[0-9]{6})[0-9]{1,3}(?=Z|[+-])", r"\1", timestamp),
        "actor": actor,
        "host": host,
        "action": ACTIONS[code],
        "target": target,
    }
    operator = fields.get("SubjectUserName", "")
    if operator in {"", "-"}:
        operator = fields.get("SubjectUserSid", "")
    return event, {"event_id": code, "record_id": record, "operator": operator}


def analyze_windows(raw: bytes) -> dict:
    """Return the standard report plus Windows context. Line numbers are event ordinals."""
    nodes = _events(raw)
    context = {}
    issues = []
    ignored = 0

    def lines():
        nonlocal ignored
        for index, node in enumerate(nodes, 1):
            try:
                result = _convert(node)
                if result is None:
                    ignored += 1
                else:
                    event, details = result
                    context[index] = (event["id"], details)
                    yield json.dumps(event)
                    continue
            except ValueError as exc:
                issues.append({"line": index, "reason": str(exc)})
            # Keep validation issues aligned with the original XML event order.
            yield ""

    report = analyze(lines())
    invalid = {issue["line"] for issue in report["issues"]}
    windows = {}
    for index, (key, details) in context.items():
        if index not in invalid:
            windows.setdefault(key, details)
    report["issues"].extend(issues)
    report["issues"].sort(key=lambda issue: issue["line"])
    report.update(ignored=ignored, windows=windows)
    report["access_review"] = _membership_history(report["events"])
    return report


def _membership_history(events: list[dict]) -> dict:
    """Link each local admin grant to its observed end, if present in this export.

    Only a direct removal or deletion closes an observation. A second grant
    makes the earlier interval uncertain. Never assume the account still has
    permissions just because the export ended.
    """
    open_grants = {}
    history = {}
    for event in events:
        key = (event["host"], event["actor"])
        action = event["action"]
        if action == "role.granted":
            open_grants[key] = event["id"]
            history[event["id"]] = {"status": "No removal observed", "end_id": None}
        elif action == "account.created":
            open_grants.pop(key, None)
        elif action in {"role.revoked", "account.deleted"} and key in open_grants:
            grant_id = open_grants.pop(key)
            status = "Membership removed" if action == "role.revoked" else "Account deleted"
            history[grant_id] = {"status": status, "end_id": event["id"]}
    return history
