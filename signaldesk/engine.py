"""Turn a stream of JSON audit records into evidence-backed alerts."""

import json
import re
from collections import OrderedDict
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone

Event = dict[str, str]
FIELDS = ("id", "time", "actor", "host", "action", "target")
TIMESTAMP = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)
EXPORT_WINDOW = timedelta(minutes=15)
NEW_ADMIN_WINDOW = timedelta(minutes=30)
DELETE_WINDOW = timedelta(minutes=5)
DELETE_LIMIT = 5


def _parse(line: str) -> tuple[datetime, Event]:
    try:
        record = json.loads(line)
    except (ValueError, RecursionError):
        raise ValueError("Invalid JSON") from None
    if not isinstance(record, dict):
        raise ValueError("Expected a JSON object")

    event = {}
    for field in FIELDS:
        value = record.get(field)
        if not isinstance(value, str) or not 1 <= len(value) <= 256:
            raise ValueError(f"Expected a string of 1–256 characters for {field}")
        if not value.strip() or not value.isprintable():
            raise ValueError(f"Blank or non-printable {field}")
        event[field] = value

    raw = event["time"]
    if not TIMESTAMP.fullmatch(raw):
        raise ValueError("Expected ISO 8601 time with seconds and Z or ±HH:MM")
    fmt = "%Y-%m-%dT%H:%M:%S" + (".%f" if "." in raw else "") + "%z"
    try:
        moment = datetime.strptime(raw, fmt).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("Invalid date, time or UTC offset") from None
    event["time"] = moment.isoformat(timespec="seconds").replace("+00:00", "Z")
    return moment, event


def _detect(records: list[tuple[datetime, Event]]) -> list[dict]:
    alerts = []
    creations: dict[tuple[str, str], tuple[datetime, str]] = {}
    grants: dict[tuple[str, str], tuple[datetime, str]] = {}
    deletions: dict[tuple[str, str], OrderedDict[str, tuple[datetime, str]]] = {}

    def alert(
        event: Event, rule: str, severity: str, title: str, summary: str,
        next_step: str, evidence: list[str],
    ) -> None:
        alerts.append({
            "id": f"SD-{len(alerts) + 1:03d}",
            "rule": rule,
            "title": title,
            "severity": severity,
            "time": event["time"],
            "actor": event["actor"],
            "host": event["host"],
            "summary": summary,
            "next_step": next_step,
            "evidence": evidence,
        })

    for moment, event in records:
        actor, host = event["actor"], event["host"]
        key = (actor, host)
        action, target, event_id = event["action"], event["target"], event["id"]

        if action == "audit.disabled":
            alert(
                event, "SD101", "high", "Audit logging disabled",
                f"{actor} disabled {target} on {host}.",
                "Check the change ticket and confirm that logging has resumed.",
                [event_id],
            )
        elif action == "audit.cleared":
            alert(
                event, "SD105", "high", "Audit log cleared",
                f"{actor} cleared {target} on {host}.",
                "Verify authorization and compare the time of the clear with forwarded logs.",
                [event_id],
            )
        elif action in {"account.created", "account.deleted"}:
            # A reused identity must not inherit history from a previous account.
            grants.pop(key, None)
            deletions.pop(key, None)
            if action == "account.created":
                creations[key] = (moment, event_id)
            else:
                creations.pop(key, None)
        elif action == "role.granted" and target == "admin":
            grants[key] = (moment, event_id)
            alert(
                event, "SD102", "medium", "Admin role granted",
                f"{actor} received the admin role on {host}.",
                "Confirm the approver, business reason and planned expiry.",
                [event_id],
            )
            # Consume once so re-grants cannot repeat the new-account alert.
            creation = creations.pop(key, None)
            if creation and moment - creation[0] <= NEW_ADMIN_WINDOW:
                alert(
                    event, "SD106", "high", "New account granted admin access",
                    f"{actor} received admin access on {host} within 30 minutes of account creation.",
                    "Verify the new account request and the approval for immediate admin access.",
                    [creation[1], event_id],
                )
        elif action == "role.revoked" and target == "admin":
            grants.pop(key, None)
        elif action == "data.exported" and key in grants:
            granted_at, grant_id = grants[key]
            if moment - granted_at <= EXPORT_WINDOW:
                alert(
                    event, "SD103", "high", "Data export after admin grant",
                    f"{actor} exported {target} within 15 minutes of gaining admin access on {host}.",
                    "Match the export to the approved task and verify its destination.",
                    [grant_id, event_id],
                )
        elif action == "file.deleted":
            # The most recent deletion per target is enough to measure distinct
            # files. Keep these entries ordered by time for cheap expiry.
            window = deletions.setdefault(key, OrderedDict())
            while window and moment - next(iter(window.values()))[0] > DELETE_WINDOW:
                window.popitem(last=False)
            previous_count = len(window)
            window[target] = (moment, event_id)
            window.move_to_end(target)
            if previous_count < DELETE_LIMIT <= len(window):
                alert(
                    event, "SD104", "medium", "Rapid file deletion",
                    f"{actor} deleted {DELETE_LIMIT} distinct files on {host} within 5 minutes.",
                    "Check for scheduled cleanup and confirm backup coverage for the affected files.",
                    [item_id for _, item_id in window.values()],
                )
    return alerts


def analyze(lines: Iterable[str]) -> dict:
    """Read JSON Lines, retain the first valid event per ID and correlate in UTC."""
    seen = set()
    records = []
    issues = []
    duplicates = 0
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            moment, event = _parse(line)
        except ValueError as error:
            issues.append({"line": number, "reason": str(error)})
            continue
        if event["id"] in seen:
            duplicates += 1
            continue
        seen.add(event["id"])
        records.append((moment, event))

    # Sort by the full timestamp, even though the displayed time omits fractions.
    # Python's stable sort preserves input order for simultaneous events.
    records.sort(key=lambda item: item[0])
    return {
        "events": [event for _, event in records],
        "alerts": _detect(records),
        "issues": issues,
        "duplicates": duplicates,
    }
