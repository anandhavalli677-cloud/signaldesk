"""Grade a frozen set of SQLite answers to SignalDesk's new-admin task."""

import argparse
import json
import random
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from fractions import Fraction
from math import comb
from pathlib import Path

from signaldesk.engine import analyze

ROOT = Path(__file__).parent
SCHEMA = """CREATE TABLE events (
    seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL,
    actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL
)"""
CREATE = "account.created"
DELETE = "account.deleted"
GRANT = "role.granted"
REVOKE = "role.revoked"


def pass_at_k(n: int, c: int, k: int) -> Fraction:
    """Fraction of size-k subsets containing at least one correct submission."""
    if not 1 <= k <= n or not 0 <= c <= n:
        raise ValueError("Expected 1 <= k <= n and 0 <= c <= n")
    return 1 - Fraction(comb(n - c, k), comb(n, k))


def row(seq, ts, action, target="admin", host="fin-07", actor="support"):
    return (seq, ts, host, actor, action, target)


def fixtures():
    """Hand-labelled cases, independent of the Python detector."""
    yield "empty stream", [], []
    yield "grant without creation", [row(1, 10, GRANT)], []
    yield "inclusive limit", [row(9, 10, CREATE), row(2, 1810, GRANT)], [(9, 2)]
    yield "one second late", [row(2, 10, CREATE), row(3, 1811, GRANT)], []
    yield "tied timestamp", [
        row(3, 20, GRANT), row(2, 20, CREATE), row(1, 20, GRANT)
    ], [(2, 3)]
    yield "account deleted", [
        row(1, 0, CREATE), row(2, 2, DELETE), row(3, 3, GRANT)
    ], []
    yield "identity replacement", [
        row(3, 5, CREATE), row(1, 9, CREATE), row(4, 10, GRANT)
    ], [(1, 4)]
    yield "first grant consumes creation", [
        row(1, 0, CREATE), row(2, 1, GRANT), row(3, 2, REVOKE), row(4, 3, GRANT)
    ], [(1, 2)]
    yield "irrelevant changes", [
        row(1, 0, CREATE), row(2, 2, GRANT, "reader"), row(3, 3, REVOKE),
        row(4, 4, "file.read"), row(5, 5, GRANT)
    ], [(1, 5)]
    yield "recipient and host isolation", [
        row(2, 0, CREATE), row(3, 1, GRANT, host="ops-03"),
        row(4, 2, GRANT, actor="Support"), row(5, 3, GRANT)
    ], [(2, 5)]
    yield "ordering across hosts", [
        row(1, 0, CREATE), row(2, 0, CREATE, host="a"), row(3, 0, CREATE, actor="qa"),
        row(6, 4, GRANT, actor="qa"), row(5, 8, GRANT, host="a"), row(4, 8, GRANT)
    ], [(3, 6), (1, 4), (2, 5)]


def expected_rows(records):
    """Extract SD106 evidence pairs, using input position to break timestamp ties."""
    lines = []
    for seq, ts, host, actor, action, target in sorted(records):
        lines.append(json.dumps({
            "id": str(seq), "time": datetime.fromtimestamp(ts, timezone.utc).isoformat(),
            "host": host, "actor": actor, "action": action, "target": target,
        }))
    report = analyze(lines)
    if report["issues"] or report["duplicates"]:
        raise ValueError("Invalid benchmark input")
    return [tuple(map(int, alert["evidence"])) for alert in report["alerts"] if alert["rule"] == "SD106"]


def cases():
    for label, records, expected in fixtures():
        if expected_rows(records) != expected:
            raise ValueError(f"The detector disagrees with the labelled case: {label}")
        yield label, records, expected
    rng = random.Random(106)
    for index in range(40):
        records = [
            row(seq, rng.randrange(100) * 60, rng.choice([CREATE, DELETE, GRANT, GRANT, REVOKE]),
                rng.choice(["admin", "admin", "reader"]), rng.choice(["fin-07", "ops-03"]),
                rng.choice(["support", "qa", "Support"]))
            for seq in range(1, 101)
        ]
        rng.shuffle(records)
        yield f"mixed stream {index + 1}", records, expected_rows(records)


def grade(query, suite):
    """Reject the whole attempt on the first mismatch, including row order."""
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute(SCHEMA)
        for label, records, expected in suite:
            db.execute("DELETE FROM events")
            db.executemany("INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)", records)
            db.execute("PRAGMA query_only = ON")
            try:
                result = db.execute(query)
                columns = [col[0] for col in result.description]
                rows = result.fetchall()
                if (columns != ["creation_seq", "grant_seq"] or rows != expected
                        or any(type(value) is not int for pair in rows for value in pair)):
                    return label
            except sqlite3.Error:
                return label
            finally:
                db.execute("PRAGMA query_only = OFF")
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--k", type=int, required=True, choices=[2, 6])
    k = parser.parse_args().k
    attempts = json.loads((ROOT / "attempts.json").read_text(encoding="utf-8"))
    if len(attempts) != 6:
        raise ValueError("Expected all six original draws")
    queries = [(ROOT / "queries" / name).read_text(encoding="utf-8") for name in attempts]
    suite = list(cases())
    if not suite or grade("SELECT 0 AS creation_seq, 0 AS grant_seq WHERE 0", suite) is None:
        raise RuntimeError("The grader must reject an always-empty query")
    passed = 0
    print(f"## SignalDesk SQL · Pass@{k}\n")
    print(f"{len(suite)} cases per attempt. Six frozen draws, {len(set(queries))} distinct texts.\n")
    for index, query in enumerate(queries, 1):
        failed_case = grade(query, suite)
        passed += failed_case is None
        result = f"failed at {failed_case}" if failed_case else "passed"
        print(f"- Attempt {index} ({attempts[index - 1]}) {result}")
    score = pass_at_k(len(attempts), passed, k)
    print(f"\n{passed}/{len(attempts)} correct. Pass@{k} = **{float(score):.2%}**.")
    print("\nOne local task with a fixed cohort. This run does not sample a model.")
    return 0 if score == 1 else 1


if __name__ == "__main__":
    raise SystemExit(main())
