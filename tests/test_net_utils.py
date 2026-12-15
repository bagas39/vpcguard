import ipaddress
import unittest

from vpcguard.models import FirewallRule, PortInterval, ProtocolRule
from vpcguard.net_utils import (
    cidrs_cover_cidr,
    classify_source_ranges,
    intervals_cover_intervals,
    normalize_network_name,
    normalize_protocol,
    parse_port_specs,
    target_scope_covers,
)


class NetUtilsTests(unittest.TestCase):
    def test_normalize_network_name_extracts_short_name(self) -> None:
        self.assertEqual(
            normalize_network_name("https://www.googleapis.com/compute/v1/projects/p1/global/networks/prod-vpc"),
            "prod-vpc",
        )
        self.assertEqual(normalize_network_name("default"), "default")
        self.assertEqual(normalize_network_name(""), "default")

    def test_classify_source_ranges_detects_split_internet_and_excludes_iap_and_hc(self) -> None:
        split_summary = classify_source_ranges(["0.0.0.0/1", "128.0.0.0/1"])
        self.assertTrue(split_summary.exposes_all_ipv4)
        self.assertTrue(split_summary.is_public_non_google)

        iap_summary = classify_source_ranges(["35.235.240.0/20"])
        self.assertTrue(iap_summary.iap_only)
        self.assertFalse(iap_summary.is_public_non_google)

        hc_summary = classify_source_ranges(["130.211.0.0/22", "35.191.0.0/16"])
        self.assertTrue(hc_summary.health_check_only)
        self.assertFalse(hc_summary.is_public_non_google)

        bad_summary = classify_source_ranges(["10.0.0.0/8", "not-a-cidr"])
        self.assertFalse(bad_summary.is_public_non_google)
        self.assertEqual(bad_summary.invalid_cidrs, ("not-a-cidr",))

    def test_parse_port_specs_handles_empty_all_ranges_and_invalid(self) -> None:
        intervals, errs = parse_port_specs("tcp", None)
        self.assertEqual(errs, [])
        self.assertEqual(intervals, (PortInterval(0, 65535),))

        merged, errs2 = parse_port_specs("tcp", ["80", "20-25", "22", "9000-8000", "bad"])
        self.assertEqual(errs2, ["9000-8000", "bad"])
        self.assertEqual(merged, (PortInterval(20, 25), PortInterval(80, 80)))

    def test_cidr_port_and_target_scope_coverage(self) -> None:
        self.assertTrue(
            cidrs_cover_cidr(("0.0.0.0/0",), ipaddress.ip_network("203.0.113.0/24"))
        )
        self.assertFalse(
            cidrs_cover_cidr(("203.0.113.0/25",), ipaddress.ip_network("203.0.113.0/24"))
        )
        self.assertTrue(
            intervals_cover_intervals((PortInterval(1, 65535),), (PortInterval(22, 22), PortInterval(3389, 3389)))
        )

        broad = FirewallRule(
            name="broad",
            network="vpc",
            direction="INGRESS",
            action="DENY",
            priority=900,
            disabled=False,
            source_ranges=("0.0.0.0/0",),
            destination_ranges=(),
            source_tags=(),
            target_tags=(),
            target_service_accounts=(),
            source_service_accounts=(),
            protocols=(ProtocolRule("tcp", (PortInterval(22, 22),)),),
            log_enabled=True,
        )
        tagged = FirewallRule(
            name="tagged",
            network="vpc",
            direction="INGRESS",
            action="ALLOW",
            priority=1000,
            disabled=False,
            source_ranges=("0.0.0.0/0",),
            destination_ranges=(),
            source_tags=(),
            target_tags=("ssh",),
            target_service_accounts=(),
            source_service_accounts=(),
            protocols=(ProtocolRule("tcp", (PortInterval(22, 22),)),),
            log_enabled=True,
        )
        self.assertTrue(target_scope_covers(broad, tagged))
        self.assertFalse(target_scope_covers(tagged, broad))

    def test_iana_protocol_numbers_ipv6_splits_and_single_host_allowlists(self) -> None:
        self.assertEqual(normalize_protocol("6"), "tcp")
        self.assertEqual(normalize_protocol("17"), "udp")
        self.assertEqual(normalize_protocol("1"), "icmp")
        self.assertEqual(normalize_protocol("132"), "sctp")

        v6_full = classify_source_ranges(["::/0"])
        self.assertTrue(v6_full.exposes_all_ipv6)
        self.assertTrue(v6_full.is_public_non_google)

        v6_split = classify_source_ranges(["::/1", "8000::/1"])
        self.assertTrue(v6_split.exposes_all_ipv6)
        self.assertTrue(v6_split.is_public_non_google)

        hosts = classify_source_ranges(["34.101.10.5/32", "2600:1900::1/128"])
        self.assertEqual(len(hosts.public_cidrs), 2)
        self.assertEqual(hosts.non_google_public_cidrs, ())
        self.assertFalse(hosts.is_public_non_google)


if __name__ == "__main__":
    unittest.main()
