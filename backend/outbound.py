"""Shared address validation for outbound HTTPS requests."""

import ipaddress
import socket


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return (
        not ip.is_global
        or ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def public_addresses(host: str) -> list[str]:
    """Resolve once and fail closed unless every returned address is public."""
    if not host:
        return []
    try:
        addresses = {ipaddress.ip_address(host)}
    except ValueError:
        try:
            addresses = {ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(host, None)}
        except (socket.gaierror, ValueError):
            return []
    if any(is_blocked_ip(address) for address in addresses):
        return []
    return sorted(str(address) for address in addresses)
