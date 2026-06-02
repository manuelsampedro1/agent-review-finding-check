import json
import tempfile
import unittest
from pathlib import Path

from agent_review_finding_check.cli import audit, main, parse_diff_files, parse_findings


class ParseTests(unittest.TestCase):
    def test_parses_markdown_findings(self):
        findings, explicit = parse_findings("- [P1] `src/auth.py:42` Missing guard causes stale sessions. Add a check.")

        self.assertFalse(explicit)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "p1")
        self.assertEqual(findings[0].file, "src/auth.py")
        self.assertEqual(findings[0].line, 42)

    def test_parses_json_findings(self):
        text = json.dumps(
            {
                "findings": [
                    {
                        "severity": "medium",
                        "file": "src/report.py",
                        "line": 88,
                        "body": "Empty input can hide missing evidence. Validate before returning success.",
                    }
                ]
            }
        )

        findings, _ = parse_findings(text)

        self.assertEqual(findings[0].severity, "p2")
        self.assertEqual(findings[0].file, "src/report.py")

    def test_parses_diff_files(self):
        diff = "diff --git a/src/auth.py b/src/auth.py\n+++ b/src/auth.py\n+return session\n"

        self.assertEqual(parse_diff_files(diff), ["src/auth.py"])


class AuditTests(unittest.TestCase):
    def test_passes_actionable_findings(self):
        report = audit(
            "- [P1] `src/auth.py:42` Missing session expiry guard allows stale sessions because the diff returns before checking expiry. Add the expiry check before returning.\n",
            "diff --git a/src/auth.py b/src/auth.py\n+++ b/src/auth.py\n+return session\n",
        )

        self.assertEqual(report.status, "pass")
        self.assertEqual(report.issues, [])

    def test_fails_missing_location_and_action(self):
        report = audit("- [P1] Maybe this auth behavior seems wrong because it can fail.\n")

        codes = {issue.code for issue in report.issues}
        self.assertIn("finding.missing_location", codes)
        self.assertIn("finding.missing_action", codes)
        self.assertIn("finding.vague_language", codes)
        self.assertEqual(report.status, "fail")

    def test_flags_outside_diff(self):
        report = audit(
            "- [P2] `src/other.py:10` Missing validation can break reports. Add validation.\n",
            "diff --git a/src/report.py b/src/report.py\n+++ b/src/report.py\n+return {}\n",
        )

        self.assertIn("finding.outside_diff", {issue.code for issue in report.issues})

    def test_no_findings_requires_residual_risk(self):
        report = audit("No findings.")

        self.assertIn("empty_review.no_residual_risk", {issue.code for issue in report.issues})

    def test_no_findings_with_risk_passes(self):
        report = audit("No findings. Residual risk: tests were not run against production data.")

        self.assertEqual(report.status, "pass")
        self.assertEqual(report.issues, [])


class CliTests(unittest.TestCase):
    def test_cli_writes_json_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = root / "findings.md"
            diff = root / "sample.diff"
            report = root / "report.json"
            findings.write_text(
                "- [P2] `src/report.py:88` Empty input can hide missing evidence. Validate before returning success.\n",
                encoding="utf-8",
            )
            diff.write_text("diff --git a/src/report.py b/src/report.py\n+++ b/src/report.py\n+return {}\n", encoding="utf-8")

            code = main(
                [
                    str(findings),
                    "--diff",
                    str(diff),
                    "--format",
                    "json",
                    "--write-report",
                    str(report),
                ]
            )

            self.assertEqual(code, 0)
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "pass")


if __name__ == "__main__":
    unittest.main()
