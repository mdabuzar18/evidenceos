"""Dedicated URL Checker Module supporting www.*, http://, https://, and bare domains."""

from __future__ import annotations

import ipaddress
import math
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional


SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click",
    "link", "zip", "mov", "ru", "su", "pw", "cc", "rest", "fit",
}

PHISHING_KEYWORDS = {
    "login", "signin", "verify", "verification", "password", "passwd",
    "credential", "wallet", "seed", "recover", "unlock", "suspend",
    "update-account", "secure-auth", "confirm", "banking", "invoice",
}

WELL_KNOWN_DOMAINS = [
    "google.com", "microsoft.com", "apple.com", "amazon.com", "paypal.com",
    "github.com", "cloudflare.com", "linkedin.com", "netflix.com", "chase.com",
]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(text)
    return round(-sum((c / n) * math.log2(c / n) for c in freq.values()), 3)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


class URLCheckerModule:
    """
    Forensic URL Checker supporting `www.*`, `http://`, `https://`, and bare hostnames.
    Produces canonicalization, transport security checks, phishing/homograph heuristics,
    and optional live HTTP/HTTPS header probing.
    """

    @staticmethod
    def parse_and_normalize(raw_input: str) -> Dict[str, Any]:
        if not isinstance(raw_input, str) or not raw_input.strip():
            raise ValueError("URL input cannot be empty.")

        cleaned = raw_input.strip().replace("\t", "").replace("\r", "").replace("\n", "")
        has_explicit_scheme = bool(re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned))

        # Support bare www.example.com, example.com, or http://... / https://...
        if has_explicit_scheme:
            candidate = cleaned
            scheme_source = "explicit"
        elif cleaned.lower().startswith("www."):
            candidate = "http://" + cleaned
            scheme_source = "inferred_www"
        else:
            candidate = "https://" + cleaned
            scheme_source = "inferred_bare"

        parts = urllib.parse.urlsplit(candidate)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are supported.")

        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            raise ValueError("URL does not contain a valid hostname.")

        port = parts.port
        is_ip = _is_ip(host)
        has_www = host.startswith("www.")
        apex_host = host[4:] if has_www else host
        www_host = host if (has_www or is_ip) else f"www.{host}"

        path = parts.path or "/"
        query = parts.query or ""
        suffix = path + (f"?{query}" if query else "")

        port_part = f":{port}" if port else ""
        canonical_url = f"{scheme}://{host}{port_part}{suffix}"
        http_url = f"http://{host}{port_part}{suffix}"
        https_url = f"https://{host}{port_part}{suffix}"
        www_url = f"{scheme}://{www_host}{port_part}{suffix}"
        non_www_url = f"{scheme}://{apex_host}{port_part}{suffix}"

        return {
            "raw_input": raw_input.strip(),
            "canonical_url": canonical_url,
            "scheme": scheme,
            "scheme_source": scheme_source,
            "host": host,
            "apex_host": apex_host,
            "has_www": has_www,
            "is_ip": is_ip,
            "port": port,
            "path": path,
            "query": query,
            "variants": {
                "http": http_url,
                "https": https_url,
                "www": www_url,
                "non_www": non_www_url,
            },
        }

    @classmethod
    def check_url(
        cls,
        raw_input: str,
        probe_live: bool = False,
        inspect_registration: bool = False,
        protected_brands: Optional[List[str]] = None,
        timeout: float = 3.0,
    ) -> Dict[str, Any]:
        from app.domains.impersonation import ImpersonationDetector

        parsed = cls.parse_and_normalize(raw_input)
        host = parsed["host"]
        scheme = parsed["scheme"]
        path_query = f"{parsed['path']}?{parsed['query']}".lower()

        risk_score = 0
        findings: List[Dict[str, str]] = []

        # 0. Brand Impersonation / Homograph Genuineness Check
        brands = list(dict.fromkeys((protected_brands or []) + WELL_KNOWN_DOMAINS))
        imp_report = ImpersonationDetector(protected_brands=brands).analyze(host)
        genuineness = "GENUINE"
        if parsed["is_ip"]:
            genuineness = "UNVERIFIED_IP"
        elif imp_report.is_impersonation_suspected or imp_report.has_mixed_script or imp_report.homoglyphs_detected:
            genuineness = "SUSPECTED_IMPERSONATION"
            risk_score += max(25, int(imp_report.max_impersonation_score * 40))
            top_sig = imp_report.signals[0].explanation if imp_report.signals else imp_report.evaluation_reason
            findings.append({
                "severity": "HIGH",
                "check": "Genuineness / Brand Impersonation",
                "detail": top_sig,
            })

        # 1. Transport security
        if scheme == "http":
            risk_score += 20
            findings.append({
                "severity": "MEDIUM",
                "check": "Plaintext HTTP Transport",
                "detail": "URL uses unencrypted http://; traffic and credentials are exposed to interception.",
            })

        # 2. IP literal host
        if parsed["is_ip"]:
            risk_score += 25
            findings.append({
                "severity": "HIGH",
                "check": "IP-Literal Hostname",
                "detail": f"Direct IP address ({host}) used instead of a registered domain name.",
            })

        # 3. Non-standard port
        if parsed["port"] and parsed["port"] not in (80, 443):
            risk_score += 15
            findings.append({
                "severity": "MEDIUM",
                "check": "Non-Standard Web Port",
                "detail": f"Service targets non-standard port {parsed['port']}.",
            })

        # 4. Credential / '@' obfuscation in raw input
        if "@" in parsed["raw_input"]:
            risk_score += 35
            findings.append({
                "severity": "CRITICAL",
                "check": "Userinfo (@) Obfuscation",
                "detail": "URL contains '@' authority trick often used to disguise the real destination host.",
            })

        # 5. Domain structure, TLD, punycode, entropy
        if not parsed["is_ip"]:
            labels = [lbl for lbl in host.split(".") if lbl]
            tld = labels[-1] if labels else ""
            if len(labels) >= 4:
                risk_score += 15
                findings.append({
                    "severity": "MEDIUM",
                    "check": "Deep Subdomain Nesting",
                    "detail": f"Hostname has {len(labels)} DNS labels ({host}), common in phishing lookalikes.",
                })
            if tld in SUSPICIOUS_TLDS:
                risk_score += 20
                findings.append({
                    "severity": "HIGH",
                    "check": "High-Risk TLD",
                    "detail": f"Top-level domain '.{tld}' is frequently abused in phishing/malware campaigns.",
                })
            if any(lbl.startswith("xn--") for lbl in labels):
                risk_score += 25
                findings.append({
                    "severity": "HIGH",
                    "check": "IDN / Punycode Homograph",
                    "detail": "Hostname contains punycode ('xn--') which can spoof visually similar characters.",
                })
            ent = _shannon_entropy(parsed["apex_host"].split(".")[0])
            if ent >= 3.8:
                risk_score += 15
                findings.append({
                    "severity": "MEDIUM",
                    "check": "High Domain Entropy (DGA Risk)",
                    "detail": f"Primary label Shannon entropy is {ent} (>= 3.8), suggestive of algorithmic generation.",
                })
        else:
            ent = 0.0

        # 6. Phishing lure keywords in path/query
        matched_kw = [kw for kw in PHISHING_KEYWORDS if kw in path_query]
        if matched_kw:
            risk_score += min(25, 10 * len(matched_kw))
            findings.append({
                "severity": "HIGH",
                "check": "Sensitive Lure Keywords in Path/Query",
                "detail": f"Matched credential/lure tokens: {', '.join(sorted(matched_kw))}.",
            })

        # 7. Optional live HTTP/HTTPS probe & Registration/DNS/TLS intelligence
        live_probe: Optional[Dict[str, Any]] = None
        registration: Optional[Dict[str, Any]] = None
        dns_info: Optional[Dict[str, Any]] = None
        tls_info: Optional[Dict[str, Any]] = None

        if probe_live:
            live_probe = cls._probe_live(parsed["canonical_url"], timeout=timeout)
            if live_probe.get("reachable") and parsed["scheme"] == "http" and str(live_probe.get("final_url", "")).startswith("https://"):
                findings.append({
                    "severity": "INFO",
                    "check": "Automatic HTTPS Upgrade",
                    "detail": f"http:// redirected cleanly to {live_probe['final_url']}.",
                })
                risk_score = max(0, risk_score - 10)

        if inspect_registration or probe_live:
            from app.domains.intelligence import DomainIntelligenceEngine
            collector = DomainIntelligenceEngine(timeout_sec=timeout)
            intel = collector.collect_all(parsed["canonical_url"])

            rdap = intel.rdap
            registration = {
                "status": rdap.status,
                "registrar": rdap.registrar or "—",
                "created_date": rdap.created_date or "—",
                "expires_date": rdap.expires_date or "—",
                "domain_age_days": rdap.domain_age_days,
                "status_codes": rdap.status_codes,
                "error": rdap.error_message,
            }
            if rdap.domain_age_days is not None and rdap.domain_age_days < 30:
                risk_score += 25
                findings.append({
                    "severity": "HIGH",
                    "check": "Newly Registered Domain",
                    "detail": f"Domain was registered {rdap.domain_age_days} day(s) ago (< 30 days), common in disposable phishing.",
                })

            dns = intel.dns
            dns_info = {
                "status": dns.status,
                "ipv4": dns.ipv4_addresses or dns.a_records,
                "ipv6": dns.ipv6_addresses or dns.aaaa_records,
                "mx": dns.mx_records,
                "ns": dns.ns_records,
            }

            tls = intel.tls
            tls_info = {
                "status": tls.verification_result,
                "issuer": tls.issuer_org or tls.issuer_cn or "—",
                "subject_cn": tls.subject_cn or "—",
                "valid_from": tls.valid_from or "—",
                "valid_to": tls.valid_to or "—",
                "days_remaining": tls.days_until_expiration,
                "is_self_signed": tls.is_self_signed,
            }
            if tls.is_self_signed or tls.verification_result in ("SELF_SIGNED", "EXPIRED", "HOSTNAME_MISMATCH"):
                risk_score += 25
                findings.append({
                    "severity": "HIGH",
                    "check": "TLS Certificate Anomaly",
                    "detail": f"Certificate verification status: {tls.verification_result}.",
                })

        risk_score = min(100, risk_score)
        if risk_score >= 60:
            verdict = "HIGH_RISK"
        elif risk_score >= 30:
            verdict = "SUSPICIOUS"
        elif risk_score > 0:
            verdict = "LOW_RISK"
        else:
            verdict = "SAFE"

        if not findings:
            findings.append({
                "severity": "INFO",
                "check": "Clean Structural Profile",
                "detail": "No structural, transport, homograph, or phishing lure anomalies detected.",
            })

        return {
            **parsed,
            "entropy": ent,
            "genuineness": genuineness,
            "impersonation_score": round(float(imp_report.max_impersonation_score), 3),
            "risk_score": risk_score,
            "verdict": verdict,
            "findings": findings,
            "live_probe": live_probe,
            "registration": registration,
            "dns": dns_info,
            "tls": tls_info,
        }

    @staticmethod
    def _probe_live(url: str, timeout: float = 3.0) -> Dict[str, Any]:
        try:
            ctx = ssl.create_default_context()
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "EVIDENCEOS-URLChecker/1.0"},
                method="HEAD",
            )
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                return {
                    "reachable": True,
                    "status_code": getattr(resp, "status", 200),
                    "final_url": resp.geturl(),
                    "server": resp.headers.get("Server", "—"),
                    "hsts": bool(resp.headers.get("Strict-Transport-Security")),
                }
        except urllib.error.HTTPError as he:
            return {
                "reachable": True,
                "status_code": he.code,
                "final_url": he.geturl(),
                "server": he.headers.get("Server", "—") if he.headers else "—",
                "hsts": bool(he.headers.get("Strict-Transport-Security")) if he.headers else False,
            }
        except Exception as exc:
            return {
                "reachable": False,
                "error": str(exc),
            }
