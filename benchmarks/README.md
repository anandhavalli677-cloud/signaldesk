# SQL benchmark for new administrator detection

Can a SQL implementation reproduce SignalDesk rule SD106, including deleted accounts, re-grants and timestamp ties? This small project benchmark measures one specific coding task. It has no external certification.

## Run locally

From the repository root, use Python 3.10 or later with SQLite window functions.

```sh
python -m benchmarks.pass_at_k --k 2
python -m benchmarks.pass_at_k --k 6
python -m unittest tests.test_benchmark -v
```

The workflow scores a **fixed set of six AI-generated answers** each time. Six separate sessions received the same prompt below without repository context, tools, test feedback or retries. Repeated answers are retained in [attempts.json](attempts.json) in draw order. The three distinct SQL texts differ mainly in aliases and formatting. They all use the same window-function strategy. CI replays those answers, with no model calls.

| Attempts | Saved answer |
| --- | --- |
| 1, 2, 6 | [A](queries/a.sql) |
| 3, 5 | [B](queries/b.sql) |
| 4 | [C](queries/c.sql) |

## Task given to each session

> Independent one-shot SQL coding evaluation. Do not read any files, do not use tools, do not delegate, do not test or request feedback. Reply with only a single SQLite SELECT query (WITH allowed), no markdown. Table events(seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, host TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL). ts is UTC epoch seconds. For each exact (host,actor) order by (ts,seq) ascending, even if seq and ts disagree. Return two integer columns creation_seq, grant_seq for every account.created followed within 0 through 1800 seconds inclusive by its first role.granted with target='admin'. An intervening account.deleted cancels a pending creation, a new account.created replaces it. Each admin grant consumes a pending creation. Revocations, other roles and all other events have no effect. Globally order results by the grant's (ts,seq) ascending. Use only this table, no parameters.

## Scoring

Each answer must pass 11 hand-labelled cases and 40 seeded streams of 100 events. The grader cross-checks the labels against the Python detector, then uses SD106 as the reference on the mixed streams. It checks exact column names, integer pairs, row order and duplicates. Tests also verify the scorer with incorrect answers.

For `n` attempts and `c` fully correct attempts, the [pass@k estimator](https://arxiv.org/abs/2107.03374) is `1 − C(n − c, k) / C(n, k)`. It measures the fraction of groups of k attempts that include at least one correct answer. Both checks require a score of 1. With six draws, Pass@2 needs at least five correct and Pass@6 needs at least one. All six happened to pass the initial evaluation.

The short task and similar answers limit what can be inferred about other tasks or future draws. A high score here says nothing about the accuracy of alerts in production or the performance of a person in an interview.
