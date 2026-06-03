from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple


SEVERITY_RE = re.compile(r"\b(P[0-3]|critical|high|medium|low|info)\b", re.IGNORECASE)
FILE_LINE_RE = re.compile(
    r"(?P<file>(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.[A-Za-z0-9_.-]+):(?P<line>[1-9][0-9]*)"
)
DIFF_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
PASS_CHECK_STATUSES = {"pass", "passed", "success", "ok"}
FAIL_CHECK_STATUSES = {"fail", "failed", "failure", "error", "blocked"}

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
    proof_packet_evidence: Tuple[Dict[str, object], ...] = ()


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
    proof_packets: List[Dict[str, object]]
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
            files.add(normalize_diff_path(match.group(2)))
        elif line.startswith("+++ b/"):
            files.add(normalize_diff_path(line[6:].strip()))
    return sorted(files)


def normalize_diff_path(raw_path: str) -> str:
    path = raw_path.strip()
    if path == "/dev/null":
        return path
    for prefix in ("a/", "b/"):
        if path.startswith(prefix):
            return path[len(prefix) :]
    return path


def contains_any(text: str, terms: Iterable[str]) -> bool:
    lowered = text.lower()
    return any(term in lowered for term in terms)


def proof_issue(severity: str, code: str, message: str, evidence: str) -> Dict[str, str]:
    return {
        "severity": severity,
        "code": code,
        "message": message,
        "evidence": evidence[:220],
    }


def proof_packet_failure(path: str, code: str, message: str, evidence: str) -> Dict[str, object]:
    return {
        "path": path,
        "status": "fail",
        "verdict": "",
        "changed_files": [],
        "passing_checks": [],
        "issues": [proof_issue("high", code, message, evidence)],
    }


def audit_proof_packet(path: str, diff_paths: Iterable[str]) -> Dict[str, object]:
    issues: List[Dict[str, str]] = []
    packet_files: List[str] = []
    passing_checks: List[str] = []
    check_statuses: List[str] = []

    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except OSError as exc:
        return proof_packet_failure(path, "proof-packet-unreadable", f"Proof packet could not be read: {exc}", path)
    except json.JSONDecodeError as exc:
        return proof_packet_failure(path, "proof-packet-invalid-json", f"Proof packet is not valid JSON: {exc}", path)

    if not isinstance(payload, dict):
        return proof_packet_failure(path, "proof-packet-invalid-shape", "Proof packet must be a JSON object.", path)

    if payload.get("schema_version") != "agent-proof-packet.v1":
        issues.append(
            proof_issue(
                "high",
                "proof-packet-wrong-schema",
                "Proof packet schema_version is not agent-proof-packet.v1.",
                path,
            )
        )

    verdict = str(payload.get("verdict", "")).strip()
    if verdict != "complete":
        issues.append(
            proof_issue(
                "high",
                "proof-packet-incomplete",
                f"Proof packet verdict is {verdict or 'missing'}, not complete.",
                path,
            )
        )

    raw_changed_files = payload.get("changed_files")
    if not isinstance(raw_changed_files, list) or not raw_changed_files:
        issues.append(
            proof_issue("high", "proof-packet-missing-changed-files", "Proof packet has no changed-file evidence.", path)
        )
    else:
        for item in raw_changed_files:
            if isinstance(item, dict) and isinstance(item.get("path"), str) and item["path"].strip():
                packet_files.append(normalize_diff_path(item["path"]))
            else:
                issues.append(
                    proof_issue("high", "proof-packet-invalid-changed-file", "Proof packet contains an invalid changed_files entry.", path)
                )

    raw_checks = payload.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks:
        issues.append(proof_issue("high", "proof-packet-missing-checks", "Proof packet has no checks.", path))
    else:
        for item in raw_checks:
            if not isinstance(item, dict):
                issues.append(proof_issue("high", "proof-packet-invalid-check", "Proof packet contains an invalid check entry.", path))
                continue
            name = str(item.get("name", "")).strip()
            status = str(item.get("status", "")).strip().lower()
            detail = str(item.get("detail", "")).strip()
            if not name or not status:
                issues.append(
                    proof_issue("high", "proof-packet-invalid-check", "Proof packet contains a nameless or statusless check.", path)
                )
                continue
            check_statuses.append(status)
            if status in PASS_CHECK_STATUSES:
                passing_checks.append(name + (f" - {detail}" if detail else ""))
            elif status not in FAIL_CHECK_STATUSES:
                issues.append(
                    proof_issue(
                        "medium",
                        "proof-packet-unknown-check-status",
                        f"Proof packet check `{name}` uses an unrecognized status.",
                        status,
                    )
                )

    if any(status in FAIL_CHECK_STATUSES for status in check_statuses):
        issues.append(proof_issue("high", "proof-packet-failing-checks", "Proof packet includes failing checks.", path))
    if not any(status in PASS_CHECK_STATUSES for status in check_statuses):
        issues.append(proof_issue("high", "proof-packet-no-passing-checks", "Proof packet has no passing checks.", path))

    missing_evidence = payload.get("missing_evidence")
    if isinstance(missing_evidence, list) and missing_evidence:
        issues.append(
            proof_issue(
                "high",
                "proof-packet-missing-evidence",
                "Proof packet still has missing evidence.",
                ", ".join(str(item) for item in missing_evidence[:5]),
            )
        )
    elif missing_evidence is not None and not isinstance(missing_evidence, list):
        issues.append(
            proof_issue("high", "proof-packet-invalid-missing-evidence", "Proof packet missing_evidence must be a list when present.", path)
        )

    open_questions = payload.get("open_questions")
    if isinstance(open_questions, list) and open_questions:
        issues.append(
            proof_issue(
                "medium",
                "proof-packet-open-questions",
                "Proof packet still has open questions.",
                ", ".join(str(item) for item in open_questions[:5]),
            )
        )
    elif open_questions is not None and not isinstance(open_questions, list):
        issues.append(
            proof_issue("medium", "proof-packet-invalid-open-questions", "Proof packet open_questions should be a list when present.", path)
        )

    diff_file_set = {normalize_diff_path(diff_path) for diff_path in diff_paths}
    packet_file_set = set(packet_files)
    if diff_file_set and packet_file_set and diff_file_set != packet_file_set:
        issues.append(
            proof_issue(
                "high",
                "proof-packet-diff-mismatch",
                "Proof packet changed files do not match the provided diff.",
                f"diff={sorted(diff_file_set)} packet={sorted(packet_file_set)}",
            )
        )

    status = "fail" if any(issue["severity"] == "high" for issue in issues) else "pass"
    return {
        "path": path,
        "status": status,
        "verdict": verdict,
        "changed_files": packet_files,
        "passing_checks": passing_checks,
        "issues": issues,
    }


def attach_proof_packet_evidence(findings: Sequence[Finding], proof_packets: Iterable[Dict[str, object]]) -> List[Finding]:
    evidence_by_file: Dict[str, List[Dict[str, object]]] = {}
    for packet in proof_packets:
        if packet.get("status") != "pass":
            continue
        packet_path = str(packet.get("path", ""))
        passing_checks = [str(check) for check in packet.get("passing_checks", [])]
        for path in packet.get("changed_files", []):
            evidence_by_file.setdefault(str(path), []).append(
                {
                    "path": packet_path,
                    "passing_checks": passing_checks,
                }
            )

    enriched: List[Finding] = []
    for finding in findings:
        evidence = tuple(evidence_by_file.get(finding.file or "", []))
        enriched.append(replace(finding, proof_packet_evidence=evidence))
    return enriched


def proof_packet_issues_as_report_issues(proof_packets: Iterable[Dict[str, object]]) -> List[Issue]:
    issues: List[Issue] = []
    for packet in proof_packets:
        for issue in packet.get("issues", []):
            if not isinstance(issue, dict):
                continue
            severity = str(issue.get("severity", "high"))
            code = str(issue.get("code", "proof-packet-invalid"))
            message = str(issue.get("message", "Proof packet issue."))
            issues.append(Issue(severity, f"proof_packet.{code}", message))
    return issues


def audit(
    findings_text: str,
    diff_text: str = "",
    allow_outside_diff: bool = False,
    proof_packet_paths: Sequence[str] = (),
) -> Report:
    findings, explicit_no_findings = parse_findings(findings_text)
    diff_files = parse_diff_files(diff_text)
    proof_packets = [audit_proof_packet(path, diff_files) for path in proof_packet_paths]
    findings = attach_proof_packet_evidence(findings, proof_packets)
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

    issues.extend(proof_packet_issues_as_report_issues(proof_packets))

    score = score_issues(issues)
    status = "pass" if score >= 80 and not any(issue.severity == "high" for issue in issues) else "fail"
    summary = {
        "findings": len(findings),
        "diff_files": len(diff_files),
        "proof_packets": len(proof_packets),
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
        proof_packets=proof_packets,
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
        "proof_packets": report.proof_packets,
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
        f"- Proof packets: {report.summary['proof_packets']}",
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

    evidence_entries = [
        (finding, evidence)
        for finding in report.findings
        for evidence in finding.proof_packet_evidence
    ]
    if evidence_entries:
        lines.extend(["", "## Proof Packet Evidence", ""])
        for finding, evidence in evidence_entries:
            checks = ", ".join(str(check) for check in evidence["passing_checks"]) if evidence["passing_checks"] else "none"
            location = f"{finding.file}:{finding.line}" if finding.file and finding.line else "missing location"
            lines.append(f"- Finding {finding.source_index} `{location}`: `{evidence['path']}` checks: {checks}")

    if report.proof_packets:
        lines.extend(["", "## Proof Packets", ""])
        for packet in report.proof_packets:
            checks = ", ".join(str(check) for check in packet["passing_checks"]) if packet["passing_checks"] else "none"
            lines.append(
                f"- `{packet['path']}` status: {packet['status']}; verdict: {packet['verdict'] or 'unknown'}; passing checks: {checks}"
            )
            for issue in packet["issues"]:
                lines.append(f"- [{issue['severity']}] {issue['code']}: {issue['message']} Evidence: `{issue['evidence']}`")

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
    parser.add_argument(
        "--proof-packet",
        action="append",
        default=[],
        help="Optional agent-proof-packet.v1 JSON evidence to verify against the diff.",
    )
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

    report = audit(
        findings_text,
        diff_text,
        allow_outside_diff=args.allow_outside_diff,
        proof_packet_paths=args.proof_packet,
    )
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
