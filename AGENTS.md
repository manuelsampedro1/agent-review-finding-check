# AGENTS.md

## Contract

- Keep this repo dependency-free and runnable with the Python standard library.
- Keep the scope to review-finding quality; do not turn it into a full code
  reviewer or vulnerability scanner.
- Prefer explicit, inspectable heuristics over hidden scoring.
- Do not add network calls, telemetry, secrets, or generated filler.
- Update tests when parser, scoring, report shape, or gate behavior changes.

## Verification

Run before closeout:

```sh
make test
make lint
make build
make smoke
```

If CLI output changes, run an example command directly and inspect the Markdown
or JSON report.
