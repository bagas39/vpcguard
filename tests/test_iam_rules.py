import unittest

from vpcguard.models import IamBinding, IamCondition, IamPolicy, Severity
from vpcguard.rules.iam import evaluate_iam_policies


class IamRulesTests(unittest.TestCase):
    def test_skips_google_managed_service_agents_by_default_but_audits_in_strict_mode(self) -> None:
        policy = IamPolicy(
            project="proj-a",
            bindings=(
                IamBinding(
                    role="roles/editor",
                    members=(
                        "serviceAccount:123456789012@cloudservices.gserviceaccount.com",
                        "serviceAccount:service-123456789012@compute-system.iam.gserviceaccount.com",
                    ),
                ),
            ),
        )
        self.assertEqual(evaluate_iam_policies([policy], strict=False), [])
        strict_findings = evaluate_iam_policies([policy], strict=True)
        self.assertGreaterEqual(len(strict_findings), 1)

    def test_audits_default_compute_user_sa_public_personal_and_owner_count(self) -> None:
        policy = IamPolicy(
            project="proj-b",
            bindings=(
                IamBinding(role="roles/viewer", members=("allAuthenticatedUsers",)),
                IamBinding(
                    role="roles/editor",
                    members=(
                        "serviceAccount:111222333444-compute@developer.gserviceaccount.com",
                        "serviceAccount:app-worker@proj-b.iam.gserviceaccount.com",
                    ),
                ),
                IamBinding(
                    role="roles/owner",
                    members=(
                        "user:alice@gmail.com",
                        "user:bob@corp.example",
                        "user:carol@corp.example",
                    ),
                ),
            ),
        )
        findings = evaluate_iam_policies([policy])
        ids = {f.rule_id for f in findings}
        self.assertEqual(
            ids,
            {"GCP-IAM-001", "GCP-IAM-002", "GCP-IAM-003", "GCP-IAM-006", "GCP-IAM-007"},
        )

    def test_aggregates_toxic_role_combo_across_separate_bindings(self) -> None:
        policy = IamPolicy(
            project="proj-c",
            bindings=(
                IamBinding(
                    role="roles/compute.instanceAdmin.v1",
                    members=("serviceAccount:ci@proj-c.iam.gserviceaccount.com",),
                ),
                IamBinding(
                    role="roles/iam.serviceAccountUser",
                    members=("serviceAccount:ci@proj-c.iam.gserviceaccount.com",),
                ),
                IamBinding(
                    role="roles/iam.serviceAccountTokenCreator",
                    members=("user:sec@corp.example",),
                    condition=IamCondition(title="time-bound", expression="request.time < timestamp('2099-01-01T00:00:00Z')"),
                ),
            ),
        )
        findings = evaluate_iam_policies([policy])
        by_id = {f.rule_id: f for f in findings}
        self.assertIn("GCP-IAM-005", by_id)
        self.assertEqual(by_id["GCP-IAM-005"].severity, Severity.CRITICAL)
        self.assertIn("GCP-IAM-004", by_id)
        # Conditional binding downgrades HIGH -> MEDIUM and sets conditional=True
        self.assertEqual(by_id["GCP-IAM-004"].severity, Severity.MEDIUM)
        self.assertTrue(by_id["GCP-IAM-004"].conditional)
        self.assertIn("time-bound", by_id["GCP-IAM-004"].reason)
        self.assertNotIn("add an IAM condition", by_id["GCP-IAM-004"].remediation)
        self.assertEqual(by_id["GCP-IAM-004"].details.get("condition_title"), "time-bound")

    def test_unconditional_sensitive_role_suggests_adding_condition(self) -> None:
        policy = IamPolicy(
            project="proj-d",
            bindings=(
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:admin@corp.example",),
                ),
            ),
        )
        findings = evaluate_iam_policies([policy])
        by_id = {f.rule_id: f for f in findings}
        self.assertIn("GCP-IAM-004", by_id)
        finding = by_id["GCP-IAM-004"]
        self.assertEqual(finding.severity, Severity.HIGH)
        self.assertFalse(finding.conditional)
        self.assertIn("add an IAM condition", finding.remediation)
        self.assertEqual(finding.details, {})

    def test_skips_deleted_principals_and_audits_workload_identity_principalset(self) -> None:
        policy = IamPolicy(
            project="proj-e",
            bindings=(
                IamBinding(
                    role="roles/owner",
                    members=(
                        "deleted:user:former@corp.example?uid=111",
                        "deleted:serviceAccount:old-sa@proj-e.iam.gserviceaccount.com?uid=222",
                        "user:current1@corp.example",
                        "user:current2@corp.example",
                    ),
                ),
                IamBinding(
                    role="roles/iam.securityAdmin",
                    members=(
                        "principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/pool/*",
                    ),
                ),
            ),
        )
        findings = evaluate_iam_policies([policy])
        self.assertEqual([f.rule_id for f in findings], ["GCP-IAM-004"])
        self.assertIn("principalSet://", findings[0].resource)

    def test_trivial_and_expired_iam_conditions(self) -> None:
        policy = IamPolicy(
            project="proj-f",
            bindings=(
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:triv1@corp.example",),
                    condition=IamCondition(title="always-on", expression="true"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:triv2@corp.example",),
                    condition=IamCondition(title="tautology", expression="(1 == 1)"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:expired@corp.example",),
                    condition=IamCondition(
                        title="past-window",
                        expression="request.time < timestamp('2020-01-01T00:00:00Z')",
                    ),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:or-cond@corp.example",),
                    condition=IamCondition(
                        title="time-or-resource",
                        expression="request.time < timestamp('2020-01-01T00:00:00Z') || resource.name.startsWith('projects/p')",
                    ),
                ),
            ),
        )
        warnings = []
        findings = evaluate_iam_policies([policy], warnings=warnings)
        by_member = {f.resource.split(" ", 1)[0]: f for f in findings}

        self.assertEqual(len(warnings), 1)
        self.assertEqual(warnings[0].code, "EXPIRED_IAM_CONDITION")
        self.assertNotIn("user:expired@corp.example", by_member)

        for member in ("user:triv1@corp.example", "user:triv2@corp.example"):
            self.assertEqual(by_member[member].severity, Severity.HIGH)
            self.assertFalse(by_member[member].conditional)
            self.assertIn("trivially always true", by_member[member].reason)

        or_finding = by_member["user:or-cond@corp.example"]
        self.assertEqual(or_finding.severity, Severity.MEDIUM)
        self.assertTrue(or_finding.conditional)

    def test_cel_disjunction_negation_inactive_and_reversed_timestamps(self) -> None:
        policy = IamPolicy(
            project="proj-g",
            bindings=(
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:disj-true@corp.example",),
                    condition=IamCondition(title="or-true", expression="true || resource.name.startsWith('p')"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:not-false@corp.example",),
                    condition=IamCondition(title="neg-false", expression="!false"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:always-false@corp.example",),
                    condition=IamCondition(title="off", expression="false"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:not-true@corp.example",),
                    condition=IamCondition(title="neg-true", expression="!true"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:conj-false@corp.example",),
                    condition=IamCondition(title="and-false", expression="false && resource.type == 'x'"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:rev-exp@corp.example",),
                    condition=IamCondition(title="rev-ts", expression="timestamp('2020-01-01T00:00:00Z') > request.time"),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:or-exp@corp.example",),
                    condition=IamCondition(
                        title="both-expired",
                        expression="request.time < timestamp('2020-01-01T00:00:00Z') || timestamp('2021-01-01T00:00:00Z') >= request.time",
                    ),
                ),
                IamBinding(
                    role="roles/resourcemanager.projectIamAdmin",
                    members=("user:neg-ts@corp.example",),
                    condition=IamCondition(
                        title="negated-ts",
                        expression="!(request.time < timestamp('2020-01-01T00:00:00Z'))",
                    ),
                ),
            ),
        )
        warnings = []
        findings = evaluate_iam_policies([policy], warnings=warnings)
        by_member = {f.resource.split(" ", 1)[0]: f for f in findings}

        for triv_m in ("user:disj-true@corp.example", "user:not-false@corp.example"):
            self.assertEqual(by_member[triv_m].severity, Severity.HIGH)
            self.assertFalse(by_member[triv_m].conditional)

        for skipped_m in (
            "user:always-false@corp.example",
            "user:not-true@corp.example",
            "user:conj-false@corp.example",
            "user:rev-exp@corp.example",
            "user:or-exp@corp.example",
        ):
            self.assertNotIn(skipped_m, by_member)

        self.assertEqual(by_member["user:neg-ts@corp.example"].severity, Severity.MEDIUM)
        self.assertTrue(by_member["user:neg-ts@corp.example"].conditional)

        warning_codes = [w.code for w in warnings]
        self.assertEqual(warning_codes.count("INACTIVE_IAM_CONDITION"), 3)
        self.assertEqual(warning_codes.count("EXPIRED_IAM_CONDITION"), 2)


if __name__ == "__main__":
    unittest.main()
