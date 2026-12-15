import json
from pathlib import Path
import tempfile
import unittest

from vpcguard.parser import InputParseError, decode_json_bytes, load_inputs, parse_json_payload


class ParserTests(unittest.TestCase):
    def test_decode_handles_utf8_utf8_bom_and_utf16_bom(self) -> None:
        sample = '[{"name": "r1"}]'
        self.assertEqual(decode_json_bytes(sample.encode("utf-8"), "u8"), [{"name": "r1"}])
        self.assertEqual(decode_json_bytes(sample.encode("utf-8-sig"), "u8bom"), [{"name": "r1"}])
        self.assertEqual(decode_json_bytes(sample.encode("utf-16"), "u16"), [{"name": "r1"}])

    def test_parses_gcp_rest_items_wrapper_and_iam_policy_wrapper(self) -> None:
        fw_wrapper = {
            "items": [
                {
                    "name": "rest-allow",
                    "network": "projects/p/global/networks/vpc1",
                    "direction": "INGRESS",
                    "priority": 1000,
                    "allowed": [{"IPProtocol": "tcp", "ports": ["80"]}],
                    "sourceRanges": ["0.0.0.0/0"],
                }
            ]
        }
        fws, iams, warns = parse_json_payload(fw_wrapper, "rest.json")
        self.assertEqual(len(fws), 1)
        self.assertEqual(fws[0].network, "vpc1")
        self.assertEqual(iams, [])
        self.assertEqual(warns, [])

        iam_wrapper = {"policy": {"bindings": [{"role": "roles/viewer", "members": ["user:a@example.com"]}]}}
        fws2, iams2, warns2 = parse_json_payload(iam_wrapper, "iam.json")
        self.assertEqual(fws2, [])
        self.assertEqual(len(iams2), 1)
        self.assertEqual(warns2, [])

    def test_parses_terraform_plan_resource_changes_and_skips_deletes(self) -> None:
        tf_plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["delete"],
                        "after": None,
                    },
                },
                {
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "tf-allow-ssh",
                            "network": "default",
                            "source_ranges": ["0.0.0.0/0"],
                            "allow": [{"protocol": "tcp", "ports": ["22"]}],
                        },
                    },
                },
                {
                    "type": "google_project_iam_member",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "project": "tf-proj",
                            "role": "roles/editor",
                            "member": "serviceAccount:app@tf-proj.iam.gserviceaccount.com",
                        },
                    },
                },
            ],
        }
        fws, iams, warns = parse_json_payload(tf_plan, "tfplan.json")
        self.assertEqual(len(fws), 1)
        self.assertEqual(fws[0].name, "tf-allow-ssh")
        self.assertEqual(len(iams), 1)
        self.assertEqual(iams[0].project, "tf-proj")
        self.assertEqual(warns, [])

    def test_resilient_mode_keeps_valid_entries_while_strict_schema_fails(self) -> None:
        raw_payload = json.dumps(
            [
                {"wrong": "missing-name"},
                {
                    "name": "partial-bad-cidr",
                    "sourceRanges": ["bad_cidr", "0.0.0.0/0"],
                    "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}],
                },
            ]
        ).encode("utf-8-sig")

        fws, _, warns, _ = load_inputs(["-"], stdin_bytes=raw_payload, strict_schema=False)
        self.assertEqual(len(fws), 1)
        self.assertEqual(len(warns), 2)
        codes = {w.code for w in warns}
        self.assertEqual(codes, {"MISSING_RULE_NAME", "INVALID_CIDR"})

        with self.assertRaises(InputParseError):
            load_inputs(["-"], stdin_bytes=raw_payload, strict_schema=True)

    def test_directory_discovery_scans_json_configs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / "fw.json").write_text(
                json.dumps([{"name": "r1", "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}], "sourceRanges": ["10.0.0.0/8"]}]),
                encoding="utf-8",
            )
            (p / ".vpcguard-ignore.json").write_text(json.dumps({"waivers": []}), encoding="utf-8")
            fws, _, _, scanned = load_inputs([tmp])
            self.assertEqual(len(fws), 1)
            self.assertEqual(len(scanned), 1)

    def test_parses_tf_empty_allow_deny_unscoped_ingress_and_iana_protocol_number(self) -> None:
        tf_plan = {
            "format_version": "1.2",
            "resource_changes": [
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
                {
                    "address": "google_compute_firewall.unscoped_ingress",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "unscoped-ingress",
                            "network": "prod-vpc",
                            "direction": "INGRESS",
                            "allow": [{"protocol": "6", "ports": ["3306"]}],
                        },
                    },
                },
                {
                    "address": "google_compute_firewall.tagged_ingress",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "tagged-ingress",
                            "network": "prod-vpc",
                            "direction": "INGRESS",
                            "source_tags": ["web-tier"],
                            "allow": [{"protocol": "tcp", "ports": ["80"]}],
                        },
                    },
                },
                {
                    "address": "google_compute_firewall.egress_rule",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "egress-rule",
                            "network": "prod-vpc",
                            "direction": "EGRESS",
                            "allow": [{"protocol": "tcp", "ports": ["443"]}],
                        },
                    },
                },
            ],
        }
        fws, _, warns = parse_json_payload(tf_plan, "tf-edge.json")
        self.assertEqual(warns, [])
        by_name = {fw.name: fw for fw in fws}

        self.assertEqual(by_name["tf-deny-ssh"].action, "DENY")
        self.assertEqual(by_name["tf-deny-ssh"].protocols[0].explicit_ports, ("22",))

        self.assertEqual(by_name["unscoped-ingress"].source_ranges, ("0.0.0.0/0",))
        self.assertEqual(by_name["unscoped-ingress"].protocols[0].protocol, "tcp")

        self.assertEqual(by_name["tagged-ingress"].source_ranges, ())
        self.assertEqual(by_name["egress_rule" if "egress_rule" in by_name else "egress-rule"].source_ranges, ())

    def test_merges_tf_planned_values_with_resource_changes_and_skips_data_sources(self) -> None:
        tf_plan = {
            "format_version": "1.2",
            "planned_values": {
                "root_module": {
                    "resources": [
                        {
                            "address": "data.google_compute_network.existing",
                            "mode": "data",
                            "type": "google_compute_firewall",
                            "values": {"name": "ignored-data"},
                        },
                        {
                            "address": "google_compute_firewall.existing_deny",
                            "mode": "managed",
                            "type": "google_compute_firewall",
                            "values": {
                                "name": "existing-deny",
                                "network": "prod-vpc",
                                "direction": "INGRESS",
                                "priority": 800,
                                "source_ranges": ["0.0.0.0/0"],
                                "allow": [],
                                "deny": [{"protocol": "tcp", "ports": ["22"]}],
                            },
                        },
                        {
                            "address": "google_compute_firewall.to_update",
                            "mode": "managed",
                            "type": "google_compute_firewall",
                            "values": {
                                "name": "updated-rule",
                                "network": "prod-vpc",
                                "source_ranges": ["10.0.0.0/8"],
                                "allow": [{"protocol": "tcp", "ports": ["80"]}],
                            },
                        },
                        {
                            "address": "google_compute_firewall.to_delete",
                            "mode": "managed",
                            "type": "google_compute_firewall",
                            "values": {"name": "deleted-rule", "network": "prod-vpc"},
                        },
                    ]
                }
            },
            "resource_changes": [
                {
                    "address": "google_compute_firewall.to_update",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["update"],
                        "after": {
                            "name": "updated-rule",
                            "network": "prod-vpc",
                            "priority": 900,
                            "source_ranges": ["0.0.0.0/0"],
                            "allow": [{"protocol": "tcp", "ports": ["443"]}],
                        },
                    },
                },
                {
                    "address": "google_compute_firewall.to_delete",
                    "type": "google_compute_firewall",
                    "change": {"actions": ["delete"], "after": None},
                },
                {
                    "address": "google_compute_firewall.new_allow",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "new-allow",
                            "network": "prod-vpc",
                            "source_ranges": ["0.0.0.0/0"],
                            "allow": [{"protocol": "tcp", "ports": ["8080"]}],
                        },
                    },
                },
            ],
        }
        fws, _, warns = parse_json_payload(tf_plan, "mixed-plan.json")
        self.assertEqual(warns, [])
        names = [fw.name for fw in fws]
        self.assertEqual(names, ["existing-deny", "updated-rule", "new-allow"])
        updated = next(fw for fw in fws if fw.name == "updated-rule")
        self.assertEqual(updated.priority, 900)

    def test_empty_firewall_array_and_audit_configs_only_iam_policy(self) -> None:
        fws, iams, warns = parse_json_payload([], "empty-fw.json")
        self.assertEqual((fws, iams, warns), ([], [], []))

        audit_only = {"version": 1, "etag": "abc=", "auditConfigs": [{"service": "allServices"}]}
        fws2, iams2, warns2 = parse_json_payload(audit_only, "audit-only-iam.json")
        self.assertEqual(fws2, [])
        self.assertEqual(len(iams2), 1)
        self.assertEqual(iams2[0].bindings, ())
        self.assertEqual(warns2, [])

    def test_directory_discovery_keeps_ignore_named_configs_and_warns_on_unrelated_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)
            (p / "firewall-ignore-legacy.json").write_text(
                json.dumps(
                    [
                        {
                            "name": "legacy-fw",
                            "allowed": [{"IPProtocol": "tcp", "ports": ["443"]}],
                            "sourceRanges": ["10.0.0.0/8"],
                        }
                    ]
                ),
                encoding="utf-8",
            )
            (p / ".vpcguard-ignore.json").write_text(json.dumps({"waivers": []}), encoding="utf-8")
            pkg = p / "package.json"
            pkg.write_text(json.dumps({"name": "web-app", "private": True}), encoding="utf-8")

            fws, _, warns, scanned = load_inputs([tmp], strict_schema=False)
            self.assertEqual([fw.name for fw in fws], ["legacy-fw"])
            self.assertEqual(len(scanned), 1)
            self.assertEqual([w.code for w in warns], ["SKIPPED_UNRECOGNIZED_JSON"])

            with self.assertRaises(InputParseError):
                load_inputs([tmp], strict_schema=True)

            with self.assertRaises(InputParseError):
                load_inputs([str(pkg)], strict_schema=False)

    def test_terraform_after_unknown_warns_without_false_defaults(self) -> None:
        tf_plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "google_compute_firewall.computed_fw",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "computed-fw",
                            "network": None,
                            "direction": "INGRESS",
                            "source_ranges": None,
                            "allow": [{"protocol": "tcp", "ports": ["80"]}],
                        },
                        "after_unknown": {
                            "id": True,
                            "network": True,
                            "source_ranges": True,
                        },
                    },
                },
                {
                    "address": "google_project_iam_member.computed_sa",
                    "type": "google_project_iam_member",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "project": "tf-proj",
                            "role": "roles/viewer",
                            "member": None,
                        },
                        "after_unknown": {"member": True},
                    },
                },
                {
                    "address": "google_project_iam_policy.computed_policy",
                    "type": "google_project_iam_policy",
                    "change": {
                        "actions": ["create"],
                        "after": {"project": "tf-proj", "policy_data": None},
                        "after_unknown": {"policy_data": True},
                    },
                },
            ],
        }
        fws, _, warns = parse_json_payload(tf_plan, "computed-plan.json")
        self.assertEqual(len(fws), 1)
        self.assertEqual(fws[0].network, "<unknown>")
        self.assertEqual(fws[0].source_ranges, ())
        self.assertEqual(len(warns), 3)
        self.assertTrue(all(w.code == "TF_UNKNOWN_VALUE" for w in warns))

        routine_plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "google_compute_firewall.normal_fw",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "normal-fw",
                            "network": "prod-vpc",
                            "direction": "INGRESS",
                            "source_ranges": ["10.0.0.0/8"],
                            "allow": [{"protocol": "tcp", "ports": ["443"]}],
                        },
                        "after_unknown": {"id": True, "self_link": True},
                    },
                }
            ],
        }
        _, _, routine_warns = parse_json_payload(routine_plan, "routine-plan.json")
        self.assertEqual(routine_warns, [])

    def test_nested_tf_after_unknown_priority_bounds_string_bools_and_member_dedup(self) -> None:
        tf_plan = {
            "format_version": "1.2",
            "resource_changes": [
                {
                    "address": "google_compute_firewall.nested_unknown",
                    "type": "google_compute_firewall",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "name": "nested-unknown",
                            "network": "prod-vpc",
                            "direction": "INGRESS",
                            "source_ranges": ["10.0.0.0/8"],
                            "allow": [{"protocol": "tcp", "ports": None}],
                        },
                        "after_unknown": {"allow": [{"ports": True}]},
                    },
                },
                {
                    "address": "google_project_iam_binding.partial_members",
                    "type": "google_project_iam_binding",
                    "change": {
                        "actions": ["create"],
                        "after": {
                            "project": "tf-proj",
                            "role": "roles/viewer",
                            "members": ["user:known@corp.example", None],
                        },
                        "after_unknown": {"members": [False, True]},
                    },
                },
            ],
        }
        fws, iams, warns = parse_json_payload(tf_plan, "nested-tf.json")
        self.assertEqual(len(fws), 1)
        self.assertEqual(len(iams), 1)
        self.assertEqual(iams[0].bindings[0].members, ("user:known@corp.example",))
        self.assertEqual([w.code for w in warns], ["TF_UNKNOWN_VALUE", "TF_UNKNOWN_VALUE"])

        raw_fw = [
            {"name": "p-bool", "priority": True, "sourceRanges": ["10.0.0.0/8"]},
            {"name": "p-neg", "priority": -5, "sourceRanges": ["10.0.0.0/8"]},
            {"name": "p-big", "priority": 70000, "sourceRanges": ["10.0.0.0/8"]},
            {
                "name": "str-bools",
                "disabled": "false",
                "sourceRanges": ["10.0.0.0/8"],
                "logConfig": {"enable": "false"},
            },
        ]
        parsed_fw, _, fw_warns = parse_json_payload(raw_fw, "fw-bounds.json")
        self.assertEqual([w.code for w in fw_warns], ["INVALID_PRIORITY", "INVALID_PRIORITY", "INVALID_PRIORITY"])
        by_name = {fw.name: fw for fw in parsed_fw}
        self.assertEqual(by_name["p-bool"].priority, 1000)
        self.assertEqual(by_name["p-neg"].priority, 1000)
        self.assertEqual(by_name["p-big"].priority, 1000)
        self.assertFalse(by_name["str-bools"].disabled)
        self.assertFalse(by_name["str-bools"].log_enabled)

        dup_iam = {
            "bindings": [
                {
                    "role": "roles/viewer",
                    "members": ["user:a@corp.example", "user:a@corp.example", "user:b@corp.example"],
                }
            ]
        }
        _, dedup_iams, dedup_warns = parse_json_payload(dup_iam, "dup-iam.json")
        self.assertEqual(dedup_warns, [])
        self.assertEqual(dedup_iams[0].bindings[0].members, ("user:a@corp.example", "user:b@corp.example"))


if __name__ == "__main__":
    unittest.main()
