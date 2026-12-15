"""CIDR, port range, and target scope helpers."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import re

from vpcguard.models import FirewallRule, PortInterval, ProtocolRule

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

GOOGLE_IAP_CIDR = ipaddress.ip_network("35.235.240.0/20")
GOOGLE_HEALTH_CHECK_CIDRS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("130.211.0.0/22"),
    ipaddress.ip_network("35.191.0.0/16"),
)

ANY_IPV4 = ipaddress.ip_network("0.0.0.0/0")
ANY_IPV6 = ipaddress.ip_network("::/0")

IANA_PROTOCOL_MAP: dict[str, str] = {
    "1": "icmp",
    "4": "ipip",
    "6": "tcp",
    "17": "udp",
    "50": "esp",
    "51": "ah",
    "58": "icmpv6",
    "132": "sctp",
}

ADMIN_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    5985: "WinRM-HTTP",
    5986: "WinRM-HTTPS",
}

DB_CACHE_PORTS: dict[int, str] = {
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}

PLAINTEXT_PORTS: dict[int, str] = {
    21: "FTP",
    23: "Telnet",
    25: "SMTP",
}

_PORT_RANGE_RE = re.compile(r"^(\d+)(?:-(\d+))?$")


@dataclass(frozen=True)
class SourceRangeSummary:
    valid_cidrs: tuple[IPNetwork, ...]
    public_cidrs: tuple[IPNetwork, ...]
    non_google_public_cidrs: tuple[IPNetwork, ...]
    iap_only: bool
    health_check_only: bool
    exposes_all_ipv4: bool
    exposes_all_ipv6: bool
    invalid_cidrs: tuple[str, ...]

    @property
    def is_public_non_google(self) -> bool:
        return bool(self.non_google_public_cidrs)


def normalize_network_name(raw_network: str) -> str:
    if not raw_network:
        return "default"
    cleaned = raw_network.strip().rstrip("/")
    if "/networks/" in cleaned:
        return cleaned.rsplit("/networks/", 1)[-1]
    if "/" in cleaned:
        return cleaned.rsplit("/", 1)[-1]
    return cleaned


def parse_cidr(raw_cidr: str) -> IPNetwork | None:
    try:
        return ipaddress.ip_network(raw_cidr.strip(), strict=False)
    except ValueError:
        return None


def is_iap_range(net: IPNetwork) -> bool:
    return isinstance(net, ipaddress.IPv4Network) and net.subnet_of(GOOGLE_IAP_CIDR)


def is_health_check_range(net: IPNetwork) -> bool:
    if not isinstance(net, ipaddress.IPv4Network):
        return False
    return any(net.subnet_of(hc) for hc in GOOGLE_HEALTH_CHECK_CIDRS)


def is_google_managed_range(net: IPNetwork) -> bool:
    return is_iap_range(net) or is_health_check_range(net)


def is_rfc1918_or_internal(net: IPNetwork) -> bool:
    if net == ANY_IPV4 or net == ANY_IPV6:
        return False
    if net.is_multicast:
        return True
    if isinstance(net, ipaddress.IPv4Network):
        cgnat = ipaddress.ip_network("100.64.0.0/10")
        if net.subnet_of(cgnat):
            return True
    return not net.is_global


def is_single_host_cidr(net: IPNetwork) -> bool:
    return net.prefixlen == net.max_prefixlen


def normalize_protocol(raw_proto: str) -> str:
    cleaned = raw_proto.strip().lower()
    return IANA_PROTOCOL_MAP.get(cleaned, cleaned)


def classify_source_ranges(raw_ranges: tuple[str, ...] | list[str]) -> SourceRangeSummary:
    valid: list[IPNetwork] = []
    invalid: list[str] = []

    for item in raw_ranges:
        net = parse_cidr(item)
        if net is None:
            invalid.append(item)
        else:
            valid.append(net)

    v4_nets = [n for n in valid if isinstance(n, ipaddress.IPv4Network)]
    v6_nets = [n for n in valid if isinstance(n, ipaddress.IPv6Network)]

    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets)) if v4_nets else []
    collapsed_v6 = list(ipaddress.collapse_addresses(v6_nets)) if v6_nets else []

    exposes_all_v4 = any(n == ANY_IPV4 for n in collapsed_v4)
    exposes_all_v6 = any(n == ANY_IPV6 for n in collapsed_v6)

    public_cidrs = [n for n in valid if not is_rfc1918_or_internal(n)]
    non_google_public = [
        n
        for n in public_cidrs
        if not is_google_managed_range(n) and not is_single_host_cidr(n)
    ]

    iap_only = bool(valid) and all(is_iap_range(n) for n in valid)
    hc_only = bool(valid) and all(is_health_check_range(n) for n in valid)

    return SourceRangeSummary(
        valid_cidrs=tuple(valid),
        public_cidrs=tuple(public_cidrs),
        non_google_public_cidrs=tuple(non_google_public),
        iap_only=iap_only,
        health_check_only=hc_only,
        exposes_all_ipv4=exposes_all_v4,
        exposes_all_ipv6=exposes_all_v6,
        invalid_cidrs=tuple(invalid),
    )


def merge_intervals(intervals: list[PortInterval]) -> tuple[PortInterval, ...]:
    if not intervals:
        return ()
    ordered = sorted(intervals, key=lambda iv: (iv.start, iv.end))
    merged = [ordered[0]]
    for iv in ordered[1:]:
        last = merged[-1]
        if iv.start <= last.end + 1:
            merged[-1] = PortInterval(last.start, max(last.end, iv.end))
        else:
            merged.append(iv)
    return tuple(merged)


def parse_port_specs(protocol: str, raw_ports: list[str] | tuple[str, ...] | None) -> tuple[tuple[PortInterval, ...], list[str]]:
    """Parse GCP port specs. Empty ports on tcp/udp/sctp or protocol 'all' means 0-65535."""
    proto = normalize_protocol(protocol)
    if proto == "all":
        return (PortInterval(0, 65535),), []

    if not raw_ports:
        if proto in {"tcp", "udp", "sctp"}:
            return (PortInterval(0, 65535),), []
        return (), []

    intervals: list[PortInterval] = []
    errors: list[str] = []
    for spec in raw_ports:
        text = str(spec).strip()
        match = _PORT_RANGE_RE.match(text)
        if not match:
            errors.append(text)
            continue
        start = int(match.group(1))
        end = int(match.group(2)) if match.group(2) is not None else start
        if start > end or start < 0 or end > 65535:
            errors.append(text)
            continue
        intervals.append(PortInterval(start, end))

    return merge_intervals(intervals), errors


def protocol_covers(high_proto: str, target_proto: str) -> bool:
    hp = normalize_protocol(high_proto)
    tp = normalize_protocol(target_proto)
    return hp == "all" or hp == tp


def intervals_cover_port(intervals: tuple[PortInterval, ...], port: int) -> bool:
    return any(iv.contains(port) for iv in intervals)


def intervals_cover_intervals(
    covering: tuple[PortInterval, ...],
    covered: tuple[PortInterval, ...],
) -> bool:
    merged_covering = merge_intervals(list(covering))
    for target in covered:
        if not any(c.covers(target) for c in merged_covering):
            return False
    return True


def intersect_ports(intervals: tuple[PortInterval, ...], catalog: dict[int, str]) -> list[tuple[int, str]]:
    hits: list[tuple[int, str]] = []
    for port in sorted(catalog):
        if intervals_cover_port(intervals, port):
            hits.append((port, catalog[port]))
    return hits


def cidrs_cover_cidr(covering_raw: tuple[str, ...], target_net: IPNetwork) -> bool:
    same_family: list[IPNetwork] = []
    for item in covering_raw:
        net = parse_cidr(item)
        if net is not None and isinstance(net, type(target_net)):
            same_family.append(net)
    if not same_family:
        return False
    collapsed = list(ipaddress.collapse_addresses(same_family))  # type: ignore[arg-type]
    return any(target_net.subnet_of(c) for c in collapsed)  # type: ignore[arg-type]


def target_scope_covers(higher: FirewallRule, lower: FirewallRule) -> bool:
    if higher.is_network_wide_target:
        return True
    if lower.is_network_wide_target:
        return False
    if lower.target_tags and not set(lower.target_tags).issubset(set(higher.target_tags)):
        return False
    if lower.target_service_accounts and not set(lower.target_service_accounts).issubset(
        set(higher.target_service_accounts)
    ):
        return False
    return True


def protocol_rules_cover(higher_protos: tuple[ProtocolRule, ...], lower_proto: ProtocolRule) -> bool:
    for hp in higher_protos:
        if not protocol_covers(hp.protocol, lower_proto.protocol):
            continue
        if hp.protocol == "all":
            return True
        if not lower_proto.ports:
            return True
        if intervals_cover_intervals(hp.ports, lower_proto.ports):
            return True
    return False
