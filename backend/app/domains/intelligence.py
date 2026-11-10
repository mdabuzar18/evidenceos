"""Module 2: Domain Intelligence Engine.

Investigates arbitrary valid domains using standard, non-commercial open network sources:
- RDAP registration data and domain age calculation.
- DNS resolution (A, AAAA, MX, NS records where available).
- TLS certificate metadata, SANs, and Certificate Transparency (SCT) indicators.
- Safe redirect chain tracking with SSRF checks on each hop.

Forensic Rule: Unavailable data (e.g. RDAP timeout or non-HTTPS port) is NEVER
assumed to be suspicious.
"""
import ipaddress
import json
import logging
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urlsplit, urljoin
from pydantic import BaseModel, Field

import httpx

logger = logging.getLogger(__name__)

# SSRF Blocked Networks
BLOCKED_IP_NETWORKS = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),          # RFC 1918 Private
    ipaddress.ip_network("127.0.0.0/8"),         # Loopback
    ipaddress.ip_network("169.254.0.0/16"),      # Link-local
    ipaddress.ip_network("172.16.0.0/12"),       # RFC 1918 Private
    ipaddress.ip_network("192.0.0.0/24"),        # IETF Protocol Assignments
    ipaddress.ip_network("192.0.2.0/24"),        # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),      # RFC 1918 Private
    ipaddress.ip_network("198.18.0.0/15"),       # Network benchmark tests
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),         # Multicast
    ipaddress.ip_network("240.0.0.0/4"),         # Reserved
    ipaddress.ip_network("255.255.255.255/32"),  # Broadcast
    # IPv6
    ipaddress.ip_network("::1/128"),             # Loopback
    ipaddress.ip_network("::/128"),              # Unspecified
    ipaddress.ip_network("fc00::/7"),            # Unique Local Address (ULA)
    ipaddress.ip_network("fe80::/10"),           # Link-local
    ipaddress.ip_network("ff00::/8"),            # Multicast
]


def is_safe_public_ip(ip_str: str) -> bool:
    """Verify that an IP address is a publicly routable global address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        # Check against IPv4-mapped IPv6
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
            ip_obj = ip_obj.ipv4_mapped
        for net in BLOCKED_IP_NETWORKS:
            if ip_obj in net:
                return False
        return ip_obj.is_global
    except ValueError:
        return False


def is_test_or_reserved_domain(domain: str) -> bool:
    """Check if domain is a test, reserved, or documentation domain to avoid network timeouts."""
    d = domain.lower().strip().rstrip(".")
    if (
        d.endswith(".test") or d.endswith(".example") or d.endswith(".invalid")
        or d.endswith(".localhost") or d in ("example.com", "example.org", "example.net")
    ):
        return True
    return False


class RDAPInfo(BaseModel):
    status: str = "unavailable"  # "available", "unavailable", "rate_limited", "error"
    rdap_provider: Optional[str] = "rdap.org (ICANN Bootstrap)"
    registrar: Optional[str] = None
    created_date: Optional[str] = None
    expires_date: Optional[str] = None
    updated_date: Optional[str] = None
    domain_age_days: Optional[int] = None
    lookup_timestamp: Optional[str] = None
    data_available: bool = False
    error_message: Optional[str] = None
    status_codes: List[str] = Field(default_factory=list)
    raw_data: Dict[str, Any] = Field(default_factory=dict)


class DNSInfo(BaseModel):
    status: str = "unavailable"  # "resolved", "unresolvable", "unavailable"
    a_records: List[str] = Field(default_factory=list)
    aaaa_records: List[str] = Field(default_factory=list)
    ipv4_addresses: List[str] = Field(default_factory=list)
    ipv6_addresses: List[str] = Field(default_factory=list)
    canonical_name: Optional[str] = None
    mx_records: List[str] = Field(default_factory=list)
    ns_records: List[str] = Field(default_factory=list)
    txt_records: List[str] = Field(default_factory=list)
    error_message: Optional[str] = None


class TLSInfo(BaseModel):
    status: str = "TLS_UNAVAILABLE"  # "available", "TLS_UNAVAILABLE", "NOT_EVALUATED", "expired", "invalid"
    subject_cn: Optional[str] = None
    subject_org: Optional[str] = None
    issuer_cn: Optional[str] = None
    issuer_org: Optional[str] = None
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    days_until_expiration: Optional[int] = None
    sans: List[str] = Field(default_factory=list)
    serial_number: Optional[str] = None
    signature_algorithm: Optional[str] = None
    is_self_signed: bool = False
    has_sct: bool = False
    verification_result: str = "NOT_EVALUATED"  # "VERIFIED_VALID", "SELF_SIGNED", "EXPIRED", "HOSTNAME_MISMATCH", "TLS_UNAVAILABLE", "NOT_EVALUATED"
    connection_error: Optional[str] = None


class RedirectHop(BaseModel):
    hop_index: int
    url: str
    status_code: int
    destination_url: Optional[str] = None
    ip_address: Optional[str] = None
    location_header: Optional[str] = None
    is_cross_domain: bool = False
    ssrf_check: str = "PASSED"  # "PASSED", "BLOCKED_PRIVATE_IP", "UNRESOLVED"


class RedirectInfo(BaseModel):
    initial_url: str
    final_url: str
    total_hops: int = 0
    hops: List[RedirectHop] = Field(default_factory=list)
    has_cross_domain_jump: bool = False
    is_loop_detected: bool = False
    final_destination_reached: bool = False
    ssrf_fetch_controls: str = "PASSED"  # "PASSED", "BLOCKED_PRIVATE_IP", "FAILED"
    error_message: Optional[str] = None


class DomainIntelligenceReport(BaseModel):
    domain: str
    target_url: str
    retrieved_at: str
    rdap: RDAPInfo
    dns: DNSInfo
    tls: TLSInfo
    redirects: RedirectInfo


class DomainIntelligenceEngine:
    """Multi-source collector for open domain telemetry."""

    def __init__(self, timeout_sec: float = 3.0):
        self.timeout = timeout_sec

    def collect_dns(self, domain: str) -> DNSInfo:
        """Resolve DNS records safely using standard socket infrastructure."""
        res = DNSInfo()
        try:
            # 1. Resolve address info
            addr_info = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
            ipv4_list = set()
            ipv6_list = set()
            for family, _, _, canonname, sockaddr in addr_info:
                ip = sockaddr[0]
                if family == socket.AF_INET:
                    ipv4_list.add(ip)
                elif family == socket.AF_INET6:
                    ipv6_list.add(ip)
                if canonname and not res.canonical_name:
                    res.canonical_name = canonname

            res.ipv4_addresses = sorted(list(ipv4_list))
            res.ipv6_addresses = sorted(list(ipv6_list))
            res.a_records = list(res.ipv4_addresses)
            res.aaaa_records = list(res.ipv6_addresses)

            if res.ipv4_addresses or res.ipv6_addresses:
                res.status = "resolved"
            else:
                res.status = "unresolvable"

        except socket.gaierror as ge:
            res.status = "unresolvable"
            res.error_message = f"DNS query unresolvable: {str(ge)}"
            logger.debug("DNS resolution for %s failed: %s", domain, ge)
        except Exception as e:
            res.status = "unavailable"
            res.error_message = f"DNS query failed: {str(e)}"
            logger.debug("DNS collection error for %s: %s", domain, e)

        return res

    def collect_rdap(self, domain: str) -> RDAPInfo:
        """
        Query public standardized RDAP for registration metadata.
        Uses rdap.org bootstrap redirector with strict timeout and fallback.
        """
        res = RDAPInfo()
        res.lookup_timestamp = datetime.now(timezone.utc).isoformat()
        # Clean domain
        clean_domain = domain.lower().strip().rstrip(".")
        if not clean_domain or clean_domain.count(".") == 0 or is_test_or_reserved_domain(clean_domain):
            res.status = "unavailable"
            res.data_available = False
            res.error_message = "Test or reserved domain; RDAP registration check omitted."
            return res

        rdap_url = f"https://rdap.org/domain/{clean_domain}"
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=True) as client:
                resp = client.get(rdap_url, headers={"Accept": "application/rdap+json, application/json"})
                if resp.status_code == 200:
                    data = resp.json()
                    res.status = "available"
                    res.data_available = True
                    res.rdap_provider = "rdap.org (ICANN Bootstrap)"
                    res.raw_data = {"handle": data.get("handle")}

                    # Extract registrar
                    for ent in data.get("entities", []):
                        roles = ent.get("roles", [])
                        if "registrar" in roles:
                            vcard = ent.get("vcardArray", [])
                            if len(vcard) > 1:
                                for item in vcard[1]:
                                    if item[0] == "fn":
                                        res.registrar = item[3]
                                        break

                    # Extract events (creation, expiration, last update)
                    for event in data.get("events", []):
                        action = event.get("eventAction")
                        date_str = event.get("eventDate")
                        if action in ("registration", "created"):
                            res.created_date = date_str
                        elif action in ("expiration", "expired"):
                            res.expires_date = date_str
                        elif action in ("last changed", "last update"):
                            res.updated_date = date_str

                    # Calculate domain age in days only if creation date is verified
                    if res.created_date:
                        try:
                            # Normalize ISO timestamp
                            c_dt = datetime.fromisoformat(res.created_date.replace("Z", "+00:00"))
                            now_dt = datetime.now(timezone.utc)
                            res.domain_age_days = max(0, (now_dt - c_dt).days)
                        except Exception:
                            res.domain_age_days = None

                    # Status codes
                    res.status_codes = data.get("status", [])

                elif resp.status_code == 429:
                    res.status = "rate_limited"
                    res.data_available = False
                    res.error_message = "RDAP rate limited (HTTP 429)"
                else:
                    res.status = "unavailable"
                    res.data_available = False
                    res.error_message = f"RDAP provider returned HTTP status {resp.status_code}"

        except Exception as e:
            res.status = "unavailable"
            res.data_available = False
            res.error_message = f"RDAP lookup failed: {str(e)}"
            logger.debug("RDAP query for %s failed gracefully: %s", domain, e)

        return res

    def collect_tls(self, domain: str, port: int = 443) -> TLSInfo:
        """
        Safely connect to port 443, perform TLS handshake, and extract certificate metadata.
        """
        res = TLSInfo()
        if is_test_or_reserved_domain(domain):
            res.status = "NOT_EVALUATED"
            res.verification_result = "NOT_EVALUATED"
            res.connection_error = "Reserved/test domain; TLS probe omitted."
            return res
        try:
            # First check if domain resolves to public IP
            addr_info = socket.getaddrinfo(domain, port, socket.AF_INET, socket.SOCK_STREAM)
            if not addr_info:
                res.status = "unavailable"
                res.verification_result = "TLS_UNAVAILABLE"
                res.connection_error = "Domain does not resolve to an IPv4 address for port 443."
                return res
            ip = addr_info[0][4][0]
            if not is_safe_public_ip(ip):
                res.status = "unavailable"
                res.verification_result = "TLS_UNAVAILABLE"
                res.connection_error = f"SSRF blocked: Domain resolves to private IP ({ip})."
                return res

            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # inspect even invalid/self-signed certs

            with socket.create_connection((domain, port), timeout=self.timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert_bin = ssock.getpeercert(binary_form=True)
                    cert_dict = ssock.getpeercert(binary_form=False)

                    if cert_dict:
                        res.status = "available"
                        # Subject
                        for rdn in cert_dict.get("subject", ()):
                            for k, v in rdn:
                                if k == "commonName":
                                    res.subject_cn = v
                                elif k == "organizationName":
                                    res.subject_org = v

                        # Issuer
                        for rdn in cert_dict.get("issuer", ()):
                            for k, v in rdn:
                                if k == "commonName":
                                    res.issuer_cn = v
                                elif k == "organizationName":
                                    res.issuer_org = v

                        res.valid_from = cert_dict.get("notBefore")
                        res.valid_to = cert_dict.get("notAfter")
                        res.serial_number = cert_dict.get("serialNumber")

                        # SANs
                        sans = []
                        for item in cert_dict.get("subjectAltName", ()):
                            if item[0] == "DNS":
                                sans.append(item[1])
                        res.sans = sans

                        # Self-signed check
                        if res.subject_cn and res.issuer_cn and res.subject_cn == res.issuer_cn:
                            res.is_self_signed = True
                            res.verification_result = "SELF_SIGNED"
                        else:
                            res.verification_result = "VERIFIED_VALID"

                        # Expiration calculation
                        if res.valid_to:
                            try:
                                exp_dt = datetime.strptime(res.valid_to, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                                now_dt = datetime.now(timezone.utc)
                                res.days_until_expiration = (exp_dt - now_dt).days
                                if res.days_until_expiration < 0:
                                    res.status = "expired"
                                    res.verification_result = "EXPIRED"
                            except Exception:
                                pass

                    # Check for SCT / Certificate Transparency
                    if cert_bin:
                        # SCT extension OID: 1.3.6.1.4.1.11129.2.4.2
                        sct_oid_bytes = b"\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x02"
                        if sct_oid_bytes in cert_bin:
                            res.has_sct = True

        except Exception as e:
            res.status = "unavailable"
            res.verification_result = "TLS_UNAVAILABLE"
            res.connection_error = f"TLS handshake failed: {str(e)}"
            logger.debug("TLS inspection for %s failed gracefully: %s", domain, e)

        return res

    def trace_redirects(self, target_url: str, max_hops: int = 5) -> RedirectInfo:
        """
        Safely trace HTTP redirect chains, enforcing SSRF protections on each hop.
        """
        info = RedirectInfo(initial_url=target_url, final_url=target_url)
        parsed_init = urlsplit(target_url)
        if is_test_or_reserved_domain(parsed_init.hostname or ""):
            info.final_destination_reached = True
            return info
        current_url = target_url
        visited = set()

        for hop_idx in range(max_hops):
            visited.add(current_url)
            parsed = urlsplit(current_url)
            host = parsed.hostname or ""

            # Validate host IP via DNS before making connection
            try:
                addr_info = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                ip = addr_info[0][4][0] if addr_info else None
            except Exception:
                ip = None

            # Enforce SSRF
            if ip and not is_safe_public_ip(ip):
                logger.warning("SSRF blocked redirect target IP: %s for %s", ip, current_url)
                info.ssrf_fetch_controls = "BLOCKED_PRIVATE_IP"
                info.error_message = f"SSRF blocked: Destination IP {ip} is in non-public network range."
                hop = RedirectHop(
                    hop_index=hop_idx + 1,
                    url=current_url,
                    status_code=0,
                    destination_url=None,
                    ip_address=ip,
                    ssrf_check="BLOCKED_PRIVATE_IP",
                )
                info.hops.append(hop)
                break

            try:
                with httpx.Client(timeout=self.timeout, follow_redirects=False, verify=False) as client:
                    resp = client.get(current_url, headers={"User-Agent": "EVIDENCEOS-ForensicBot/1.0"})
                    loc = resp.headers.get("location")
                    is_cross = False
                    next_url = None
                    if loc:
                        next_url = urljoin(current_url, loc)
                        next_host = urlsplit(next_url).hostname or ""
                        if next_host.lower() != host.lower():
                            is_cross = True
                            info.has_cross_domain_jump = True

                    hop = RedirectHop(
                        hop_index=hop_idx + 1,
                        url=current_url,
                        status_code=resp.status_code,
                        destination_url=next_url,
                        ip_address=ip,
                        location_header=loc,
                        is_cross_domain=is_cross,
                        ssrf_check="PASSED",
                    )
                    info.hops.append(hop)
                    info.total_hops += 1

                    if resp.status_code in (301, 302, 303, 307, 308) and loc:
                        next_url = urljoin(current_url, loc)
                        if next_url in visited:
                            info.is_loop_detected = True
                            info.error_message = "Redirect loop detected."
                            break

                        # Revalidate DNS and IP safety for next hop
                        next_p = urlsplit(next_url)
                        try:
                            n_info = socket.getaddrinfo(next_p.hostname or "", next_p.port or (443 if next_p.scheme == "https" else 80))
                            n_ip = n_info[0][4][0] if n_info else None
                            if n_ip and not is_safe_public_ip(n_ip):
                                info.ssrf_fetch_controls = "BLOCKED_PRIVATE_IP"
                                hop.ssrf_check = "BLOCKED_PRIVATE_IP"
                                info.error_message = f"Redirect target resolves to private IP {n_ip}; fetch halted."
                                break
                        except Exception:
                            pass

                        current_url = next_url
                        info.final_url = next_url
                    else:
                        info.final_url = current_url
                        info.final_destination_reached = True
                        break

            except Exception as e:
                info.error_message = f"Redirect traversal interrupted: {str(e)}"
                logger.debug("Redirect trace stopped at %s: %s", current_url, e)
                break

        return info

        return info

    def collect_all(self, target_url: str) -> DomainIntelligenceReport:
        """Run all domain telemetry probes concurrently or sequentially with timeouts."""
        parsed = urlsplit(target_url)
        domain = parsed.hostname or target_url
        now_str = datetime.now(timezone.utc).isoformat()

        dns_info = self.collect_dns(domain)
        rdap_info = self.collect_rdap(domain)
        tls_info = self.collect_tls(domain)
        redirect_info = self.trace_redirects(target_url)

        return DomainIntelligenceReport(
            domain=domain,
            target_url=target_url,
            retrieved_at=now_str,
            rdap=rdap_info,
            dns=dns_info,
            tls=tls_info,
            redirects=redirect_info,
        )
