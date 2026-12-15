import unittest

from vpcguard.models import FirewallRule, PortInterval, ProtocolRule
from vpcguard.net_utils import parse_port_specs
from vpcguard.parser import parse_json_payload
from vpcguard.rules.firewall import evaluate_firewall_rules


def _fw(
    name: str,
    *,
    network: str = "prod-vpc",
    direction: str = "INGRESS",
    action: str = "ALLOW",
    priority: int = 1000,
    disabled: bool = False,
    source_ranges: tuple[str, ...] = ("0.0.0.0/0",),
    target_tags: tuple[str, ...] = ("app",),
    proto: str = "tcp",
    ports: list[str] | None = None,
    log_enabled: bool = True,
) -> FirewallRule:
    intervals, _ = parse_port_specs(proto, ports)
    return FirewallRule(
        name=name,
        network=network,
        direction=direction,
        action=action,
        priority=priority,
        disabled=disabled,
        source_ranges=source_ranges,
        destination_ranges=(),
        source_tags=(),
        target_tags=target_tags,
        target_service_accounts=(),
        source_service_accounts=(),
        protocols=(ProtocolRule(protocol=proto, ports=intervals),),
        log_enabled=log_enabled,
    )


class FirewallRulesTests(unittest.TestCase):
    def test_detects_all_ports_admin_db_plaintext_network_wide_logging_and_default_vpc(self) -> None:
        rules = [
            _fw(
                "allow-all-on-default",
                network="default",
                proto="tcp",
                ports=None,  # Empty ports in TCP == 0-65535
                target_tags=(),
                log_enabled=False,
            )
        ]
        findings = evaluate_firewall_rules(rules)
        ids = {f.rule_id for f in findings}
        self.assertEqual(
            ids,
            {
                "GCP-FW-001",
                "GCP-FW-002",
                "GCP-FW-003",
                "GCP-FW-004",
                "GCP-FW-005",
                "GCP-FW-006",
                "GCP-FW-007",
            },
        )

    def test_excludes_disabled_egress_iap_and_health_checks(self) -> None:
        rules = [
            _fw("disabled-ssh", disabled=True, ports=["22"], target_tags=(), log_enabled=False),
            _fw("egress-all", direction="EGRESS", proto="all", target_tags=(), log_enabled=False),
            _fw("allow-iap-ssh", source_ranges=("35.235.240.0/20",), ports=["22"], log_enabled=True),
            _fw("allow-hc", source_ranges=("130.211.0.0/22", "35.191.0.0/16"), ports=["8080"], target_tags=(), log_enabled=True),
        ]
        findings = evaluate_firewall_rules(rules)
        self.assertEqual(findings, [])

    def test_higher_or_equal_priority_deny_neutralizes_admin_exposure(self) -> None:
        rules = [
            _fw("allow-ssh", priority=1000, ports=["22"], target_tags=("bastion",), log_enabled=True),
            _fw("deny-ssh-tie", action="DENY", priority=1000, ports=["22"], target_tags=(), log_enabled=True),
        ]
        findings = evaluate_firewall_rules(rules)
        ids = {f.rule_id for f in findings}
        self.assertNotIn("GCP-FW-002", ids)
        self.assertNotIn("GCP-FW-008", ids)

    def test_lower_priority_deny_does_not_suppress_exposure_and_triggers_fw008(self) -> None:
        rules = [
            _fw("allow-all-web-and-ssh", priority=900, ports=["22", "80"], target_tags=(), log_enabled=True),
            _fw("deny-ssh-later", action="DENY", priority=1000, ports=["22"], target_tags=("bastion",), log_enabled=True),
        ]
        findings = evaluate_firewall_rules(rules)
        ids = {f.rule_id for f in findings}
        self.assertIn("GCP-FW-002", ids)
        self.assertIn("GCP-FW-008", ids)

    def test_partial_target_scope_deny_does_not_suppress_network_wide_allow(self) -> None:
        rules = [
            _fw("allow-wide-db", priority=1000, ports=["5432"], target_tags=(), log_enabled=True),
            _fw("deny-only-bastion-db", action="DENY", priority=500, ports=["5432"], target_tags=("bastion",), log_enabled=True),
        ]
        findings = evaluate_firewall_rules(rules)
        ids = {f.rule_id for f in findings}
        self.assertIn("GCP-FW-003", ids)

    def test_split_internet_and_port_range_triggers_db_and_all_ports_when_applicable(self) -> None:
        rules = [
            _fw(
                "split-range",
                source_ranges=("0.0.0.0/1", "128.0.0.0/1"),
                ports=["1000-7000"],
                target_tags=("db",),
                log_enabled=True,
            )
        ]
        findings = evaluate_firewall_rules(rules)
        ids = {f.rule_id for f in findings}
        self.assertIn("GCP-FW-003", ids)
        self.assertIn("GCP-FW-002", ids)  # 3389, 5985, 5986 are inside 1000-7000

    def test_ipv6_split_iana_protocol_single_host_and_tf_deny_precedence(self) -> None:
        v6_split_rule = _fw(
            "v6-split-ssh",
            source_ranges=("::/1", "8000::/1"),
            ports=["22"],
            log_enabled=True,
        )
        self.assertIn("GCP-FW-002", {f.rule_id for f in evaluate_firewall_rules([v6_split_rule])})

        single_host_rule = _fw(
            "pinned-office-ssh",
            source_ranges=("34.101.10.5/32",),
            ports=["22"],
            log_enabled=True,
        )
        self.assertEqual(evaluate_firewall_rules([single_host_rule]), [])

        iana_rules, _, iana_warns = parse_json_payload(
            [
                {
                    "name": "iana-mysql",
                    "network": "prod-vpc",
                    "sourceRanges": ["0.0.0.0/0"],
                    "targetTags": ["db"],
                    "logConfig": {"enable": True},
                    "allowed": [{"IPProtocol": "6", "ports": ["3306"]}],
                }
            ],
            "iana.json",
        )
        self.assertEqual(iana_warns, [])
        self.assertIn("GCP-FW-003", {f.rule_id for f in evaluate_firewall_rules(iana_rules)})

        tf_payload = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "google_compute_firewall.allow_ssh",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "tf-allow-ssh",
                            "network": "prod-vpc",
                            "direction": "INGRESS",
                            "priority": 1000,
                            "source_ranges": ["0.0.0.0/0"],
                            "target_tags": ["bastion"],
                            "allow": [{"protocol": "tcp", "ports": ["22"]}],
                            "log_config": [{"metadata": "INCLUDE_ALL_METADATA"}],
                        },
                    },
                },
                {
                    "address": "google_compute_firewall.deny_ssh",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "tf-deny-ssh",
                            "network": "prod-vpc",
                            "direction": "INGRESS",
                            "priority": 900,
                            "source_ranges": ["0.0.0.0/0"],
                            "allow": [],
                            "deny": [{"protocol": "tcp", "ports": ["22"]}],
                        },
                    },
                },
            ],
        }
        parsed_rules, _, warns = parse_json_payload(tf_payload, "tf-precedence.json")
        self.assertEqual(warns, [])
        tf_ids = {f.rule_id for f in evaluate_firewall_rules(parsed_rules)}
        self.assertNotIn("GCP-FW-002", tf_ids)
        self.assertNotIn("GCP-FW-008", tf_ids)

    def test_multi_rule_deny_union_covers_split_cidrs_targets_and_ports(self) -> None:
        # Split CIDRs across two DENY rules neutralize broad ALLOW
        split_cidr_rules = [
            _fw("allow-ssh", priority=1000, ports=["22"], target_tags=("bastion",), log_enabled=True),
            _fw("deny-lower", action="DENY", priority=900, source_ranges=("0.0.0.0/1",), ports=["22"], target_tags=()),
            _fw("deny-upper", action="DENY", priority=950, source_ranges=("128.0.0.0/1",), ports=["22"], target_tags=()),
        ]
        self.assertNotIn("GCP-FW-002", {f.rule_id for f in evaluate_firewall_rules(split_cidr_rules)})

        # Split target tags across two DENY rules neutralize multi-tag ALLOW
        split_target_rules = [
            _fw("allow-web-ssh", priority=1000, ports=["22"], target_tags=("web-a", "web-b"), log_enabled=True),
            _fw("deny-web-a", action="DENY", priority=900, ports=["22"], target_tags=("web-a",)),
            _fw("deny-web-b", action="DENY", priority=910, ports=["22"], target_tags=("web-b",)),
        ]
        self.assertNotIn("GCP-FW-002", {f.rule_id for f in evaluate_firewall_rules(split_target_rules)})
        self.assertIn("GCP-FW-002", {f.rule_id for f in evaluate_firewall_rules(split_target_rules[:2])})

        # Split port ranges across two DENY rules neutralize all-ports ALLOW
        split_port_rules = [
            _fw("allow-all-tcp", priority=1000, proto="tcp", ports=None, target_tags=("app",), log_enabled=True),
            _fw("deny-low-ports", action="DENY", priority=900, proto="tcp", ports=["0-1023"], target_tags=()),
            _fw("deny-high-ports", action="DENY", priority=910, proto="tcp", ports=["1024-65535"], target_tags=()),
        ]
        split_port_ids = {f.rule_id for f in evaluate_firewall_rules(split_port_rules)}
        self.assertFalse(split_port_ids & {"GCP-FW-001", "GCP-FW-002", "GCP-FW-003", "GCP-FW-004"})

    def test_multi_rule_allow_union_shadows_lower_priority_deny(self) -> None:
        split_cidr_shadow = [
            _fw("allow-lower-half", priority=800, source_ranges=("0.0.0.0/1",), ports=["22"], target_tags=()),
            _fw("allow-upper-half", priority=850, source_ranges=("128.0.0.0/1",), ports=["22"], target_tags=()),
            _fw("deny-all-ssh", action="DENY", priority=1000, source_ranges=("0.0.0.0/0",), ports=["22"], target_tags=()),
        ]
        fw008_hits = [f for f in evaluate_firewall_rules(split_cidr_shadow) if f.rule_id == "GCP-FW-008"]
        self.assertEqual(len(fw008_hits), 1)
        self.assertEqual(fw008_hits[0].details["shadowed_by"], ["allow-lower-half", "allow-upper-half"])
        self.assertEqual(fw008_hits[0].details["allow_priority"], 800)

        split_tag_shadow = [
            _fw("allow-web-a", priority=700, ports=["22"], target_tags=("web-a",)),
            _fw("allow-web-b", priority=750, ports=["22"], target_tags=("web-b",)),
            _fw("deny-both-web", action="DENY", priority=900, ports=["22"], target_tags=("web-a", "web-b")),
        ]
        self.assertTrue(any(f.rule_id == "GCP-FW-008" for f in evaluate_firewall_rules(split_tag_shadow)))
        partial_allow = [split_tag_shadow[0], split_tag_shadow[2]]
        self.assertFalse(any(f.rule_id == "GCP-FW-008" for f in evaluate_firewall_rules(partial_allow)))


if __name__ == "__main__":
    unittest.main()
