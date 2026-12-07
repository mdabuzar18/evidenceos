"""Automated Containment & Firewall Rule Generator for EVIDENCEOS."""

from __future__ import annotations

import ipaddress
import json
import uuid
from datetime import datetime, timezone
from typing import Dict


def _is_valid_ip(val: str) -> bool:
    try:
        ipaddress.ip_address((val or "").strip())
        return True
    except ValueError:
        return False


def _is_rfc1918_or_loopback(val: str) -> bool:
    try:
        addr = ipaddress.ip_address((val or "").strip())
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local:
        return True
    rfc1918 = (
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
    )
    return isinstance(addr, ipaddress.IPv4Address) and any(addr in net for net in rfc1918)


def generate_containment_actions(
    src_ip: str,
    dst_ip: str,
    dst_port: int = 0,
    protocol: str = "TCP",
    attack_category: str = "Suspicious Activity",
) -> Dict[str, str]:
    """Generate analyst-ready containment rules across Linux, Windows, Cisco ACL, and STIX 2.1."""
    target_ip = dst_ip if _is_valid_ip(dst_ip) and not _is_rfc1918_or_loopback(dst_ip) else src_ip
    if not _is_valid_ip(target_ip):
        target_ip = dst_ip or src_ip or "0.0.0.0"

    proto = (protocol or "tcp").lower()
    if proto not in {"tcp", "udp", "icmp"}:
        proto = "tcp"
    port_clause_ipt = f" --dport {int(dst_port)}" if dst_port and proto in {"tcp", "udp"} else ""
    port_clause_nft = f" {proto} dport {int(dst_port)}" if dst_port and proto in {"tcp", "udp"} else ""
    port_clause_win = f" remoteport={int(dst_port)}" if dst_port and proto in {"tcp", "udp"} else ""

    iptables_rule = (
        f"# Block {attack_category} endpoint ({target_ip})\n"
        f"sudo iptables -I OUTPUT 1 -d {target_ip} -p {proto}{port_clause_ipt} -j DROP\n"
        f"sudo iptables -I INPUT 1 -s {target_ip} -j DROP"
    )

    nftables_rule = (
        f"# nftables containment for {attack_category}\n"
        f"sudo nft add rule inet filter output ip daddr {target_ip}{port_clause_nft} counter drop\n"
        f"sudo nft add rule inet filter input ip saddr {target_ip} counter drop"
    )

    windows_netsh = (
        f"REM Windows Defender Firewall block for {attack_category}\n"
        f"netsh advfirewall firewall add rule name=\"EVIDENCEOS_BLOCK_{target_ip}\" "
        f"dir=out action=block remoteip={target_ip} protocol={proto.upper()}{port_clause_win}\n"
        f"netsh advfirewall firewall add rule name=\"EVIDENCEOS_BLOCK_IN_{target_ip}\" "
        f"dir=in action=block remoteip={target_ip}"
    )

    cisco_acl = (
        f"! Cisco IOS Extended ACL Containment\n"
        f"ip access-list extended EVIDENCEOS_CONTAIN\n"
        f" deny {proto} any host {target_ip}"
        + (f" eq {int(dst_port)}" if dst_port and proto in {"tcp", "udp"} else "")
        + f"\n deny ip host {target_ip} any\n permit ip any any"
    )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stix_bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": f"indicator--{uuid.uuid4()}",
                "created": now_iso,
                "modified": now_iso,
                "name": f"EVIDENCEOS Block: {target_ip} ({attack_category})",
                "pattern": f"[ipv4-addr:value = '{target_ip}']",
                "pattern_type": "stix",
                "valid_from": now_iso,
                "labels": ["malicious-activity"],
            }
        ],
    }

    return {
        "target_ip": target_ip,
        "iptables": iptables_rule,
        "nftables": nftables_rule,
        "windows_netsh": windows_netsh,
        "cisco_acl": cisco_acl,
        "stix_json": json.dumps(stix_bundle, indent=2),
    }
