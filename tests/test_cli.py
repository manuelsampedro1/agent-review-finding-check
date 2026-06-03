import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from agent_review_finding_check.cli import audit, audit_proof_packet, main, parse_diff_files, parse_findings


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

    def test_valid_proof_packet_marks_matching_finding_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proof_path = write_proof_packet(root)

            report = audit(
                "- [P1] `src/auth.py:42` Missing session expiry guard allows stale sessions because the diff returns before checking expiry. Add the expiry check before returning.\n",
                SAMPLE_DIFF,
                proof_packet_paths=[str(proof_path)],
            )

        self.assertEqual(report.status, "pass")
        self.assertEqual(report.proof_packets[0]["status"], "pass")
        self.assertEqual(report.findings[0].proof_packet_evidence[0]["path"], str(proof_path))
        self.assertIn("make test - unit suite passed", report.findings[0].proof_packet_evidence[0]["passing_checks"])

    def test_proof_packet_does_not_hide_finding_quality_issues(self):
        with tempfile.TemporaryDirectory() as tmp:
            proof_path = write_proof_packet(Path(tmp))

            report = audit(
                "- [P1] `src/auth.py:42` Missing session expiry allows stale sessions because expiry is skipped.\n",
                SAMPLE_DIFF,
                proof_packet_paths=[str(proof_path)],
            )

        self.assertEqual(report.proof_packets[0]["status"], "pass")
        self.assertIn("finding.missing_action", {issue.code for issue in report.issues})

    def test_incomplete_proof_packet_fails_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            proof_path = write_proof_packet(Path(tmp), verdict="incomplete", missing_evidence=["review command"])

            report = audit(
                "- [P1] `src/auth.py:42` Missing session expiry guard allows stale sessions because the diff returns before checking expiry. Add the expiry check before returning.\n",
                SAMPLE_DIFF,
                proof_packet_paths=[str(proof_path)],
            )

        self.assertEqual(report.status, "fail")
        self.assertEqual(report.proof_packets[0]["status"], "fail")
        self.assertIn("proof_packet.proof-packet-incomplete", {issue.code for issue in report.issues})

    def test_proof_packet_must_match_diff_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            proof_path = write_proof_packet(Path(tmp), changed_files=["src/auth.py"])

            proof = audit_proof_packet(str(proof_path), parse_diff_files(SAMPLE_DIFF))

        self.assertEqual(proof["status"], "fail")
        self.assertTrue(any(issue["code"] == "proof-packet-diff-mismatch" for issue in proof["issues"]))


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
                    "--proof-packet",
                    str(write_proof_packet(root, changed_files=["src/report.py"])),
                    "--format",
                    "json",
                    "--write-report",
                    str(report),
                ]
            )

            self.assertEqual(code, 0)
            payload = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(payload["status"], "pass")
            self.assertEqual(payload["proof_packets"][0]["status"], "pass")
            self.assertEqual(payload["findings"][0]["proof_packet_evidence"][0]["path"], str(root / "proof-packet.json"))

    def test_cli_fails_invalid_proof_packet(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            findings = root / "findings.md"
            diff = root / "sample.diff"
            proof = write_proof_packet(root, changed_files=["src/other.py"])
            findings.write_text(
                "- [P1] `src/auth.py:42` Missing session expiry guard allows stale sessions because the diff returns before checking expiry. Add the expiry check before returning.\n",
                encoding="utf-8",
            )
            diff.write_text(SAMPLE_DIFF, encoding="utf-8")

            with redirect_stdout(StringIO()):
                code = main([str(findings), "--diff", str(diff), "--proof-packet", str(proof), "--format", "json"])

            self.assertEqual(code, 1)


SAMPLE_DIFF = """diff --git a/src/auth.py b/src/auth.py
index 1111111..2222222 100644
--- a/src/auth.py
+++ b/src/auth.py
@@ -39,6 +39,7 @@ def load_session(user_id):
     session = store.get(user_id)
+    return session
     if session.is_expired():
         return None
diff --git a/src/report.py b/src/report.py
index 3333333..4444444 100644
--- a/src/report.py
+++ b/src/report.py
@@ -85,6 +85,7 @@ def build_report(findings):
     if findings is None:
         raise ValueError("missing findings")
+    if findings == []:
+        return {"status": "pass"}
"""


def write_proof_packet(root, *, changed_files=None, verdict="complete", checks=None, missing_evidence=None):
    payload = {
        "schema_version": "agent-proof-packet.v1",
        "title": "Review finding evidence",
        "verdict": verdict,
        "changed_files": [{"path": path} for path in (changed_files or ["src/auth.py", "src/report.py"])],
        "checks": checks or [{"name": "make test", "status": "pass", "detail": "unit suite passed"}],
        "missing_evidence": missing_evidence or [],
        "open_questions": [],
    }
    path = Path(root) / "proof-packet.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


if __name__ == "__main__":
    unittest.main()
