WITH relevant AS (
    SELECT
        seq,
        ts,
        action,
        LAG(seq) OVER w AS creation_seq,
        LAG(ts) OVER w AS creation_ts,
        LAG(action) OVER w AS previous_action
    FROM events
    WHERE action IN ('account.created', 'account.deleted')
       OR (action = 'role.granted' AND target = 'admin')
    WINDOW w AS (PARTITION BY host, actor ORDER BY ts, seq)
)
SELECT creation_seq, seq AS grant_seq
FROM relevant
WHERE action = 'role.granted'
  AND previous_action = 'account.created'
  AND ts - creation_ts BETWEEN 0 AND 1800
ORDER BY ts, seq;
