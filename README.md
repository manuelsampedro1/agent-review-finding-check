# Agent Review Finding Check

Audit code-review findings before they are sent to a human reviewer, PR thread,
or proof packet.

Coding agents can produce review comments that sound useful but miss the basics:
no file or line, vague severity, weak impact, no fix, or findings that do not
map to the reviewed diff. `agent-review-finding-check` turns that into a small
local gate.

It is dependency-free and intentionally narrow.

## What It Checks

- Every finding has a severity such as `P0`, `P1`, `P2`, `P3`, `high`,
  `medium`, or `low`.
- Every finding points to a concrete `file:line` location.
- Referenced files exist in the supplied diff unless explicitly allowed.
- Each finding explains impact or risk.
- Each finding includes an actionable fix or next step.
- High-priority findings include evidence language, not just assertion.
- Vague phrases such as "maybe", "probably", "seems", or "I think" are flagged.
- Empty reviews must explicitly say there are no findings and preserve residual
  risks or testing gaps.
- Optional `agent-proof-packet.v1` evidence is verified before it can support a
  finding, and invalid packets fail the gate.

## Install

```sh
python3 -m pip install .
```

For local development:

```sh
make test
make lint
make build
make smoke
```

## Usage

```sh
agent-review-finding-check examples/review-findings.md --diff examples/sample.diff
```

Strict gate:

```sh
agent-review-finding-check examples/review-findings.md \
  --diff examples/sample.diff \
  --min-score 90 \
  --fail-on medium
```

JSON output:

```sh
agent-review-finding-check examples/review-findings.md \
  --diff examples/sample.diff \
  --format json
```

Proof-packet-backed review:

```sh
agent-review-finding-check examples/review-findings.md \
  --diff examples/sample.diff \
  --proof-packet examples/proof-packet.json \
  --min-score 90 \
  --fail-on medium
```

The proof packet must be complete, include passing checks, contain changed-file
evidence, have no missing evidence, and match the supplied diff files exactly.
Passing packet checks are attached as evidence to findings that reference the
same changed files. They do not suppress missing severity, missing location,
missing impact, missing action, vague language, or outside-diff findings.

## Finding Format

Markdown:

```md
- [P1] `src/auth.py:42` Missing session expiry check lets stale sessions stay
  valid after logout. Add an expiry guard before returning the session.
```

JSON:

```json
{
  "findings": [
    {
      "severity": "P1",
      "file": "src/auth.py",
      "line": 42,
      "body": "Missing session expiry check lets stale sessions stay valid after logout. Add an expiry guard before returning the session."
    }
  ]
}
```

## Exit Codes

- `0`: Review findings passed the configured gates.
- `1`: Score or severity gate failed.
- `2`: Input or usage error.

## Why This Exists

A review finding should leave the next action obvious. If it lacks location,
impact, evidence, or a fix path, it costs reviewer attention without improving
the code.
