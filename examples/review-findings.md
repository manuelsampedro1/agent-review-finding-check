# Review Findings

- [P1] `src/auth.py:42` Missing session expiry guard allows stale sessions to
  remain valid after logout because the diff returns the session before checking
  expiry. Add an expiry check before returning the session.

- [P2] `src/report.py:88` Empty report input now returns success, which can
  hide missing evidence in review packets. Validate that at least one finding
  exists or return a blocked status.
