from datetime import date
import json
import unittest

from vpcguard.baseline import WaiverEntry, apply_waivers
from vpcguard.models import AuditReport, Finding, Severity
from vpcguard.reporters import render_json, render_markdown, render_sarif, render_text


class BaselineAndReportersTests(unittest.TestCase):
    def _sample_report(self) -> AuditReport:
        f1 = Finding(
            rule_id="GCP-FW-002",
            title="Public admin port",
            severity=Severity.CRITICAL,
            resource_type="firewall",
            resource="prod-vpc/allow-ssh",
            source_file="fw.json",
            reason="Port 22 open",
            remediation="Use IAP",
            cis_ref="CIS 3.6",
        )
        f2 = Finding(
            rule_id="GCP-FW-006",
            title="Logging disabled",
            severity=Severity.LOW,
            resource_type="firewall",
            resource="prod-vpc/allow-ssh",
            source_file="fw.json",
            reason="logConfig disabled",
            remediation="Enable logging",
            cis_ref="CIS 3.8",
        )
        return AuditReport(
            firewall_rules_count=1,
            iam_policies_count=0,
            findings=[f1, f2],
            scanned_files=["fw.json"],
        )

    def test_active_waiver_suppresses_and_expired_waiver_warns(self) -> None:
        report = self._sample_report()
        waivers = [
            WaiverEntry(
                rule_id="GCP-FW-006",
                resource="allow-ssh",  # matches short name suffix
                reason="Accepted low finding",
                expires_at=date(2099, 1, 1),
            ),
            WaiverEntry(
                rule_id="GCP-FW-002",
                resource="prod-vpc/allow-ssh",
                reason="Old migration waiver",
                expires_at=date(2020, 1, 1),
            ),
        ]
        apply_waivers(report, waivers, today=date(2026, 12, 15))
        self.assertEqual([f.rule_id for f in report.findings], ["GCP-FW-002"])
        self.assertEqual([f.rule_id for f in report.waived_findings], ["GCP-FW-006"])
        self.assertEqual(len(report.warnings), 1)
        self.assertEqual(report.warnings[0].code, "EXPIRED_WAIVER")

    def test_reporters_output_valid_text_json_markdown_and_sarif(self) -> None:
        report = self._sample_report()

        txt = render_text(report)
        self.assertIn("GCP-FW-002", txt)

        parsed_json = json.loads(render_json(report))
        self.assertEqual(parsed_json["summary"]["counts"]["CRITICAL"], 1)

        md = render_markdown(report)
        self.assertIn("| CRITICAL | `GCP-FW-002` |", md)

        sarif = json.loads(render_sarif(report))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 2)
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "vpcguard")


if __name__ == "__main__":
    unittest.main()
