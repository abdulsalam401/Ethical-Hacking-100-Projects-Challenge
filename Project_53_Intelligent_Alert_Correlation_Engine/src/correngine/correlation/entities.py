"""IP and entity helpers used by correlation rules."""

from __future__ import annotations

from ipaddress import ip_address, ip_network

INTERNAL_NETWORKS = (
    ip_network("10.0.0.0/8"),
    ip_network("172.16.0.0/12"),
    ip_network("192.168.0.0/16"),
    ip_network("127.0.0.0/8"),
    ip_network("169.254.0.0/16"),
    ip_network("fc00::/7"),
    ip_network("fe80::/10"),
)


def is_external_ip(value: str | None) -> bool:
    """Return True for routable source addresses.

    RFC 5737 documentation ranges are deliberately treated as external so the
    synthetic lab datasets exercise the same paths as public indicators.
    """
    if not value:
        return False
    try:
        address = ip_address(value)
    except ValueError:
        return False
    if address.is_loopback:
        return False
    return not any(address in network for network in INTERNAL_NETWORKS)
