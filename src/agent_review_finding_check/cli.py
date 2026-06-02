from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


SEVERITY_RE = re.compile(r"\b(P[0-3]|critical|high|medium|low|info)\b", re.IGNORECASE)
FILE_LINE_RE = re.compile(
    r"(?P<file>(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+):(?P<line>[1-9][0-9]*)"
)
DIFF_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")

IMPACT_TERMS = {
    "impact",
    "risk",
    "because",
    "causes",
    "breaks",
    "fails",
    "leaks",
    "crashes",
    "allows",
    "prevents",
    "regression",
    "security",
    "incorrect",
    "unsafe",
    "unreachable",
    "stale",
    "silent",
    "hide",
    "hides",
    "missing",
}

ACTION_TERMS = {
    "fix",
    "change",
    "add",
    "remove",
    "guard",
    "validate",
    "handle",
    "check",
    "update",
    "return",
    "reject",
    "ensure",
    "move",
    "rename",
    "replace",
    "document",
}

EVIDENCE_TERMS = {
    "line",
    "diff",
    "when",
    "because",
    "repro",
    "example",
    "observed",
    "fails",
    "allows",
    "causes",
    "returns",
    "skips",
}

VAGUE_PHRASES = (
    "maybe",
    "probably",
    "seems",
    "looks like",
    "i think",
    "might be",
    "could maybe",
    "nit:",
    "minor maybe",
)

NO_FINDINGS_RE = re.compile(r"\b(no findings|no issues|nothing to report)\b", re.IGNORECASE)
RESIDUAL_RE = re.compile(r"\b(residual|risk|gap|not run|not verified|testing gap|follow-up)\b", re.IGNORECASE)


@dataclass(frozen=True)
class Finding:
    severity: Optional[str]
    file: Optional[str]
    line: Optional[int]
    body: str
    source_index: int


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    message: str
    finding_index: Optional[int] = None


@dataclass(frozen=True)
class Report:
    status: str
    score: int
    summary: Dict[str, int]
    findings: List[Finding]
    diff_files: List[str]
    issues: List[Issue]
    explicit_no_findings: bool


def normalize_severity(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    lowered = value.lower()
    mapping = {
        "critical": "p0",
        "high": "p1",
        "medium": "p2",
        "low": "p3",
        "info": "p3",
    }
    if lowered in mapping:
        return mapping[lowered]
    if re.fullmatch(r"p[0-3]", lowered):
        return lowered
    return None


def parse_findings(text: str) -> Tuple[List[Finding], bool]:
    stripped = text.strip()
    if not stripped:
        return [], False

    parsed = parse_json_findings(stripped)
    if parsed is not None:
        return parsed, False

    explicit_no_findings = bool(NO_FINDINGS_RE.search(text))
    if explicit_no_findings and not SEVERITY_RE.search(text) and not FILE_LINE_RE.search(text):
        return [], True
    blocks = split_markdown_blocks(text)
    findings: List[Finding] = []
    for index, block in enumerate(blocks, start=1):
        severity_match = SEVERITY_RE.search(block)
        ref_match = FILE_LINE_RE.search(block)
        body = strip_leading_metadata(clean_text(block))
        if not body:
            continue
        findings.append(
            Finding(
                severity=normalize_severity(severity_match.group(1) if severity_match else None),
                file=ref_match.group("file") if ref_match else None,
                line=int(ref_match.group("line")) if ref_match else None,
                body=body,
                source_index=index,
            )
        )
    return findings, explicit_no_findings


def parse_json_findings(text: str) -> Optional[List[Finding]]:
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return None

    if isinstance(payload, dict):
        raw_findings = payload.get("findings") or payload.get("issues") or []
    elif isinstance(payload, list):
        raw_findings = payload
    else:
        return []

    findings: List[Finding] = []
    for index, raw in enumerate(raw_findings, start=1):
        if isinstance(raw, str):
            severity_match = SEVERITY_RE.search(raw)
            ref_match = FILE_LINE_RE.search(raw)
            findings.append(
                Finding(
                    severity=normalize_severity(severity_match.group(1) if severity_match else None),
                    file=ref_match.group("file") if ref_match else None,
                    line=int(ref_match.group("line")) if ref_match else None,
                    body=clean_text(raw),
                    source_index=index,
                )
            )
        elif isinstance(raw, dict):
            body = str(raw.get("body") or raw.get("message") or raw.get("description") or "").strip()
            file_value = raw.get("file") or raw.get("path")
            line_value = raw.get("line")
            if not file_value or not line_value:
                ref_match = FILE_LINE_RE.search(body)
                if ref_match:
                    file_value = file_value or ref_match.group("file")
                    line_value = line_value or ref_match.group("line")
            findings.append(
                Finding(
                    severity=normalize_severity(str(raw.get("severity", ""))),
                    file=str(file_value) if file_value else None,
                    line=int(line_value) if str(line_value or "").isdigit() else None,
                    body=body,
                    source_index=index,
                )
            )
    return [finding for finding in findings if finding.body]


def split_markdown_blocks(text: str) -> List[str]:
    blocks: List[str] = []
    current: List[str] = []

    for line in text.splitlines():
        starts_finding = bool(re.match(r"^\s*([-*]\s+|\d+[.)]\s+|#+\s+)", line))
        if starts_finding and current:
            blocks.append("\n".join(current))
            current = [line]
        elif line.strip():
            current.append(line)
        elif current:
            blocks.append("\n".join(current))
            current = []
    if current:
        blocks.append("\n".join(current))

    return [
        block
        for block in blocks
        if SEVERITY_RE.search(block) or FILE_LINE_RE.search(block) or len(block.split()) >= 8
    ]


def clean_text(text: str) -> str:
    text = re.sub(r"^\s*([-*]\s+|\d+[.)]\s+|#+\s+)", "", text.strip())
    text = text.replace("`", "")
    return re.sub(r"\s+", " ", text).strip()


def strip_leading_metadata(text: str) -> str:
    text = re.sub(r"^\[?(?:P[0-3]|critical|high|medium|low|info)\]?\s*", "", text, flags=re.IGNORECASE)
    text = FILE_LINE_RE.sub("", text, count=1)
    text = re.sub(r"^\s*[-:]\s*", "", text)
    return re.sub(r"\s+", " ", text).strip()


def parse_diff_files(text: str) -> List[str]:
    files: Set[str] = set()
    for line in text.splitlines():
        match = DIFF_FILE_RE.match(line)
        if match:
            files.add(match.group(2))
        elif line.startswith("+++ b/"):
            files.add(line[6:].strip())
    return sorted(files)


def contains_any(text: str, terms: Iterable[str]) -> bool:
    lowered = text.lower()
    return any(term in lowered for term in terms)


def audit(findings_text: str, diff_text: str = "", allow_outside_diff: bool = False) -> Report:
    findings, explicit_no_findings = parse_findings(findings_text)
    diff_files = parse_diff_files(diff_text)
    diff_file_set = set(diff_files)
    issues: List[Issue] = []

    if not findings:
        if explicit_no_findings:
            if not RESIDUAL_RE.search(findings_text):
                issues.append(
                    Issue(
                        "medium",
                        "empty_review.no_residual_risk",
                        "No-findings review should preserve residual risks or testing gaps.",
                    )
                )
        else:
            issues.append(Issue("high", "review.no_findings", "No review findings were found."))

    seen_refs: Set[Tuple[str, int]] = set()
    for finding in findings:
        idx = finding.source_index
        if not finding.severity:
            issues.append(Issue("high", "finding.missing_severity", "Finding is missing severity.", idx))
        if not finding.file or not finding.line:
            issues.append(
                Issue("high", "finding.missing_location", "Finding is missing a concrete file:line.", idx)
            )
        else:
            ref = (finding.file, finding.line)
            if ref in seen_refs:
                issues.append(
                    Issue("low", "finding.duplicate_location", "Multiple findings reference the same file:line.", idx)
                )
            seen_refs.add(ref)
            if diff_file_set and finding.file not in diff_file_set and not allow_outside_diff:
                issues.append(
                    Issue(
                        "medium",
                        "finding.outside_diff",
                        "Finding references a file that is not present in the supplied diff.",
                        idx,
                    )
                )

        if not contains_any(finding.body, IMPACT_TERMS):
            issues.append(
                Issue("medium", "finding.missing_impact", "Finding does not explain impact or risk.", idx)
            )
        if not contains_any(finding.body, ACTION_TERMS):
            issues.append(
                Issue("medium", "finding.missing_action", "Finding does not include an actionable fix.", idx)
            )
        if finding.severity in {"p0", "p1"} and not contains_any(finding.body, EVIDENCE_TERMS):
            issues.append(
                Issue("high", "finding.high_priority_without_evidence", "High-priority finding lacks evidence.", idx)
            )
        if contains_any(finding.body, VAGUE_PHRASES):
            issues.append(
                Issue("low", "finding.vague_language", "Finding contains vague or hedged language.", idx)
            )

    score = score_issues(issues)
    status = "pass" if score >= 80 and not any(issue.severity == "high" for issue in issues) else "fail"
    summary = {
        "findings": len(findings),
        "diff_files": len(diff_files),
        "issues": len(issues),
        "high": sum(1 for issue in issues if issue.severity == "high"),
        "medium": sum(1 for issue in issues if issue.severity == "medium"),
        "low": sum(1 for issue in issues if issue.severity == "low"),
    }
    return Report(
        status=status,
        score=score,
        summary=summary,
        findings=findings,
        diff_files=diff_files,
        issues=issues,
        explicit_no_findings=explicit_no_findings,
    )


def score_issues(issues: Sequence[Issue]) -> int:
    score = 100
    penalties = {"high": 25, "medium": 12, "low": 4}
    for issue in issues:
        score -= penalties.get(issue.severity, 4)
    return max(0, score)


def report_to_dict(report: Report) -> Dict[str, object]:
    return {
        "status": report.status,
        "score": report.score,
        "summary": report.summary,
        "findings": [asdict(finding) for finding in report.findings],
        "diff_files": report.diff_files,
        "issues": [asdict(issue) for issue in report.issues],
        "explicit_no_findings": report.explicit_no_findings,
    }


def render_markdown(report: Report) -> str:
    lines = [
        "# Agent Review Finding Check",
        "",
        f"Status: **{report.status}**",
        f"Score: **{report.score}/100**",
        "",
        "## Summary",
        "",
        f"- Findings: {report.summary['findings']}",
        f"- Diff files: {report.summary['diff_files']}",
        f"- Issues: {report.summary['issues']}",
        f"- High issues: {report.summary['high']}",
        f"- Medium issues: {report.summary['medium']}",
        f"- Low issues: {report.summary['low']}",
    ]

    if report.diff_files:
        lines.extend(["", "## Diff Files", ""])
        for path in report.diff_files:
            lines.append(f"- `{path}`")

    lines.extend(["", "## Findings", ""])
    if report.findings:
        for finding in report.findings:
            loc = f"{finding.file}:{finding.line}" if finding.file and finding.line else "missing location"
            severity = finding.severity or "missing severity"
            lines.append(f"- `{severity}` `{loc}`: {finding.body}")
    else:
        lines.append("- No findings parsed.")

    lines.extend(["", "## Issues", ""])
    if report.issues:
        for issue in report.issues:
            suffix = f" Finding: {issue.finding_index}" if issue.finding_index else ""
            lines.append(f"- `{issue.severity}` `{issue.code}`: {issue.message}{suffix}")
    else:
        lines.append("- No issues found.")

    return "\n".join(lines) + "\n"


def read_optional(path: Optional[str]) -> str:
    if not path:
        return ""
    return Path(path).read_text(encoding="utf-8")


def severity_rank(severity: str) -> int:
    return {"none": 99, "low": 1, "medium": 2, "high": 3}[severity]


def fails_severity_gate(issues: Sequence[Issue], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = severity_rank(fail_on)
    return any(severity_rank(issue.severity) >= threshold for issue in issues)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-review-finding-check",
        description="Audit coding-agent review findings for severity, location, impact, and actionability.",
    )
    parser.add_argument("findings", help="Markdown or JSON review findings file.")
    parser.add_argument("--diff", help="Unified diff file for changed-file validation.")
    parser.add_argument("--allow-outside-diff", action="store_true", help="Allow findings outside supplied diff.")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--write-report", help="Write rendered report to this path.")
    parser.add_argument("--min-score", type=int, default=80, help="Minimum passing score.")
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high"),
        default="high",
        help="Fail when any issue at this severity or higher appears.",
    )
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        findings_text = Path(args.findings).read_text(encoding="utf-8")
        diff_text = read_optional(args.diff)
    except OSError as exc:
        print(f"agent-review-finding-check: {exc}", file=sys.stderr)
        return 2

    report = audit(findings_text, diff_text, allow_outside_diff=args.allow_outside_diff)
    if args.format == "json":
        output = json.dumps(report_to_dict(report), indent=2, sort_keys=True) + "\n"
    else:
        output = render_markdown(report)

    if args.write_report:
        try:
            Path(args.write_report).write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"agent-review-finding-check: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)

    failed = report.score < args.min_score or fails_severity_gate(report.issues, args.fail_on)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
