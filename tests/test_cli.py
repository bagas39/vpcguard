import io
from contextlib import redirect_stderr, redirect_stdout
import json
from pathlib import Path
import tempfile
import unittest

from vpcguard.cli import main

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class CliTests(unittest.TestCase):
    def test_examples_scan_exit_codes_and_fail_on(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_default = main(["scan", str(EXAMPLES_DIR), "--format", "json"])
        self.assertEqual(rc_default, 0)
        data = json.loads(buf.getvalue())
        self.assertGreater(data["summary"]["counts"]["CRITICAL"], 0)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_fail = main(
                [
                    "scan",
                    str(EXAMPLES_DIR),
                    "--ignore-file",
                    str(EXAMPLES_DIR / "vpcguard-ignore.json"),
                    "--fail-on",
                    "high",
                    "--format",
                    "sarif",
                ]
            )
        self.assertEqual(rc_fail, 1)
        sarif = json.loads(buf2.getvalue())
        self.assertEqual(sarif["version"], "2.1.0")

    def test_stdin_pipe_and_output_file(self) -> None:
        payload = json.dumps(
            [{"name": "safe-internal", "allowed": [{"IPProtocol": "tcp", "ports": ["8080"]}], "sourceRanges": ["10.0.0.0/8"], "network": "custom-vpc"}]
        ).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "report.md"
            rc = main(
                ["scan", "-", "--fail-on", "low", "--format", "markdown", "-o", str(out_path)],
                stdin_bytes=payload,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(out_path.exists())
            self.assertIn("No active findings detected.", out_path.read_text(encoding="utf-8"))

    def test_invalid_input_returns_exit_2_and_rules_returns_0(self) -> None:
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_missing = main(["scan", "Z:/definitely/does/not/exist.json"])
        self.assertEqual(rc_missing, 2)

        rules_buf = io.StringIO()
        with redirect_stdout(rules_buf):
            rc_rules = main(["rules", "--type", "firewall"])
        self.assertEqual(rc_rules, 0)
        self.assertIn("GCP-FW-008", rules_buf.getvalue())

    def test_gcsb_lab_exports_parse_strict_and_handle_iam_v3_conditions(self) -> None:
        fw_path = str(EXAMPLES_DIR / "gcsb-lab-firewall.json")
        iam_path = str(EXAMPLES_DIR / "gcsb-lab-iam.json")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main(["scan", fw_path, iam_path, "--strict-schema", "--format", "json"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["warnings"], [])
        self.assertEqual(data["summary"]["firewall_rules"], 6)
        self.assertEqual(data["summary"]["iam_policies"], 1)

        findings = data["findings"]
        fw002_resources = {f["resource"] for f in findings if f["rule_id"] == "GCP-FW-002"}
        self.assertIn("default/default-allow-ssh", fw002_resources)
        self.assertIn("default/default-allow-rdp", fw002_resources)

        all_resources = {f["resource"] for f in findings}
        self.assertNotIn("default/allow-http-https-dns-egress", all_resources)
        self.assertNotIn("default/deny-all-egress", all_resources)

        iam004 = [
            f
            for f in findings
            if f["rule_id"] == "GCP-IAM-004" and "student-04-3bed730fe147@qwiklabs.net" in f["resource"]
        ]
        self.assertEqual(len(iam004), 1)
        self.assertTrue(iam004[0]["conditional"])
        self.assertEqual(iam004[0]["severity"], "MEDIUM")
        self.assertIn("allow_only_curriculum_roles", iam004[0]["reason"])
        self.assertNotIn("add an IAM condition", iam004[0]["remediation"])

        default_agent = "670355651046@cloudservices.gserviceaccount.com"
        self.assertFalse(any(default_agent in f["resource"] for f in findings))

        strict_buf = io.StringIO()
        with redirect_stdout(strict_buf):
            rc_strict = main(["scan", fw_path, iam_path, "--strict", "--format", "json"])
        self.assertEqual(rc_strict, 0)
        strict_data = json.loads(strict_buf.getvalue())
        strict_findings = strict_data["findings"]
        self.assertEqual(len(strict_findings), len(findings) + 1)
        self.assertTrue(
            any(f["rule_id"] == "GCP-IAM-002" and default_agent in f["resource"] for f in strict_findings)
        )


if __name__ == "__main__":
    unittest.main()
