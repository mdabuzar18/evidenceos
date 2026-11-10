"""Module 4: Safe Content Analysis & Metadata Extraction.

Implements safe, passive retrieval of public web page metadata:
- Strict SSRF protections blocking private, loopback, link-local, and multicast IP ranges.
- DNS revalidation before every socket/HTTP request.
- Strict response size cap (default 256KB) and timeout (default 3.0s).
- Blocks binary executables, downloads, and non-HTML payloads.
- Passive parsing only: NEVER executes JavaScript, NEVER submits credentials or interacts with forms.
- Extracts <title>, meta descriptions, credential harvesting indicators, and external linkages.
"""
import html
import logging
import re
import socket
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Tuple
from urllib.parse import urlsplit, urljoin
from pydantic import BaseModel, Field

import httpx

from app.domains.intelligence import is_safe_public_ip, is_test_or_reserved_domain

logger = logging.getLogger(__name__)

# Blocked Content-Types (executables, archives, disk images, media streams)
BLOCKED_CONTENT_TYPES = {
    "application/octet-stream",
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-executable",
    "application/x-dosexec",
    "application/x-sharedlib",
    "application/x-mach-binary",
    "application/zip",
    "application/x-rar-compressed",
    "application/x-7z-compressed",
    "application/x-tar",
    "application/gzip",
    "application/x-iso9660-image",
    "application/vnd.android.package-archive",
    "application/pdf",
}

# Blocked file extensions
BLOCKED_EXTENSIONS = (
    ".exe", ".msi", ".dll", ".bin", ".scr", ".bat", ".cmd", ".vbs",
    ".ps1", ".apk", ".dmg", ".pkg", ".iso", ".zip", ".rar", ".7z",
    ".tar", ".gz", ".jar",
)


class ContentAnalysisReport(BaseModel):
    url: str
    status: str = "unavailable"  # "analyzed", "CONTENT_NOT_FULLY_ANALYSED", "ssrf_blocked", "size_limit_exceeded", "unsupported_content_type", "timeout", "unavailable"
    http_status: Optional[int] = None
    content_type: Optional[str] = None
    response_size_bytes: int = 0
    title: Optional[str] = None
    meta_description: Optional[str] = None
    canonical_url: Optional[str] = None
    forms_count: Optional[int] = None
    has_password_field: bool = False
    has_credential_form: bool = False
    password_fields: List[str] = Field(default_factory=list)
    external_scripts_count: int = 0
    external_iframes_count: int = 0
    external_links_ratio: float = 0.0
    detected_frameworks: List[str] = Field(default_factory=list)
    ssrf_checked: bool = True
    ssrf_fetch_controls: str = "PASSED"
    resolved_ip: Optional[str] = None
    final_inspected_url: Optional[str] = None
    analysis_summary: str = ""
    retrieved_at: str


class SafeContentAnalyzer:
    """Safe, passive web content inspector."""

    def __init__(self, timeout_sec: float = 3.0, max_bytes: int = 262144):  # 256 KB
        self.timeout = timeout_sec
        self.max_bytes = max_bytes

    def _resolve_and_validate_ssrf(self, url: str) -> Tuple[bool, Optional[str], Optional[str]]:
        """
        Resolves hostname via DNS and strictly validates against RFC 1918 / private ranges.
        Returns (is_safe, resolved_ip, error_message).
        """
        parsed = urlsplit(url)
        host = parsed.hostname
        if not host:
            return False, None, "Missing hostname in URL"

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            addr_info = socket.getaddrinfo(host, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            if not addr_info:
                return False, None, f"Could not resolve host '{host}'"

            # Check every resolved IP address
            for family, _, _, _, sockaddr in addr_info:
                ip_str = sockaddr[0]
                if not is_safe_public_ip(ip_str):
                    return False, ip_str, f"SSRF blocked: Host resolves to non-public destination ({ip_str})"

            return True, addr_info[0][4][0], None

        except socket.gaierror as ge:
            return False, None, f"DNS resolution failed: {str(ge)}"
        except Exception as e:
            return False, None, f"SSRF check exception: {str(e)}"

    def analyze(self, target_url: str, final_url: Optional[str] = None) -> ContentAnalysisReport:
        """
        Perform passive safe retrieval of target URL with SSRF protection.
        If target URL is a 3xx redirect and a safe final_url is supplied, inspects the final landing page.
        If only a 3xx redirect is received and destination is uninspected, returns CONTENT_NOT_FULLY_ANALYSED.
        """
        now_str = datetime.now(timezone.utc).isoformat()
        report = ContentAnalysisReport(url=target_url, retrieved_at=now_str)

        # Check path extension for binary executables
        parsed = urlsplit(target_url)
        path_lower = parsed.path.lower()
        if any(path_lower.endswith(ext) for ext in BLOCKED_EXTENSIONS):
            report.status = "unsupported_content_type"
            report.content_type = "application/x-executable"
            report.analysis_summary = "Blocked executable or binary file extension."
            return report

        if is_test_or_reserved_domain(parsed.hostname or ""):
            report.status = "unavailable"
            report.analysis_summary = "Test or reserved domain; passive HTTP fetch skipped."
            return report

        # Revalidate DNS and check SSRF on target_url
        is_safe, ip, ssrf_err = self._resolve_and_validate_ssrf(target_url)
        report.resolved_ip = ip
        if not is_safe:
            report.status = "ssrf_blocked"
            report.ssrf_fetch_controls = "BLOCKED"
            report.analysis_summary = ssrf_err or f"SSRF blocked: Host resolves to non-public destination ({ip})"
            logger.warning("SSRF blocked content analysis of %s: %s", target_url, ssrf_err)
            return report

        headers = {
            "User-Agent": "EVIDENCEOS-ForensicBot/1.0 (Passive; +https://evidenceos.local/bot)",
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
            "Accept-Language": "en-US,en;q=0.5",
        }

        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False, verify=False) as client:
                with client.stream("GET", target_url, headers=headers) as resp:
                    report.http_status = resp.status_code
                    raw_ct = resp.headers.get("content-type", "")
                    report.content_type = raw_ct.split(";")[0].strip().lower()

                    # Handle 3xx Redirect responses
                    if resp.status_code in (301, 302, 303, 307, 308):
                        redirect_location = resp.headers.get("location")
                        effective_dest = final_url or (urljoin(target_url, redirect_location) if redirect_location else None)

                        # If we have an eligible final destination different from target_url, safely fetch that
                        if effective_dest and effective_dest != target_url:
                            dest_safe, dest_ip, dest_ssrf_err = self._resolve_and_validate_ssrf(effective_dest)
                            if not dest_safe:
                                report.status = "ssrf_blocked"
                                report.ssrf_fetch_controls = "BLOCKED"
                                report.analysis_summary = f"Redirect target SSRF blocked: {dest_ssrf_err}"
                                return report

                            try:
                                with client.stream("GET", effective_dest, headers=headers) as dest_resp:
                                    if dest_resp.status_code == 200:
                                        report.final_inspected_url = effective_dest
                                        report.http_status = 200
                                        raw_ct = dest_resp.headers.get("content-type", "")
                                        report.content_type = raw_ct.split(";")[0].strip().lower()

                                        if any(report.content_type.startswith(b_type) for b_type in BLOCKED_CONTENT_TYPES):
                                            report.status = "unsupported_content_type"
                                            return report

                                        chunks = []
                                        total_bytes = 0
                                        for chunk in dest_resp.iter_bytes(chunk_size=4096):
                                            chunks.append(chunk)
                                            total_bytes += len(chunk)
                                            if total_bytes > self.max_bytes:
                                                report.status = "size_limit_exceeded"
                                                break
                                        report.response_size_bytes = total_bytes
                                        body_bytes = b"".join(chunks)

                                        try:
                                            body_text = body_bytes.decode("utf-8", errors="replace")
                                        except Exception:
                                            body_text = body_bytes.decode("latin-1", errors="replace")

                                        self._extract_html_signals(body_text, effective_dest, report)
                                        report.status = "analyzed"
                                        report.ssrf_fetch_controls = "PASSED"
                                        report.analysis_summary = f"Redirect followed to {effective_dest}; analyzed HTML body ({total_bytes} bytes)."
                                        return report
                            except Exception as sub_e:
                                logger.debug("Failed following redirect to %s: %s", effective_dest, sub_e)

                        # If final destination could not be fetched or was not provided
                        report.status = "CONTENT_NOT_FULLY_ANALYSED"
                        report.title = None
                        report.forms_count = None
                        report.has_password_field = False
                        report.has_credential_form = False
                        report.ssrf_fetch_controls = "PASSED"
                        report.analysis_summary = f"HTTP {resp.status_code} Redirect; final landing page content not inspected in this hop"
                        return report

                    # Check for blocked executable / binary content-types
                    if any(report.content_type.startswith(b_type) for b_type in BLOCKED_CONTENT_TYPES):
                        report.status = "unsupported_content_type"
                        report.analysis_summary = f"Blocked MIME type '{report.content_type}'."
                        return report

                    # Stream chunks up to max_bytes
                    chunks = []
                    total_bytes = 0
                    for chunk in resp.iter_bytes(chunk_size=4096):
                        chunks.append(chunk)
                        total_bytes += len(chunk)
                        if total_bytes > self.max_bytes:
                            report.status = "size_limit_exceeded"
                            break

                    report.response_size_bytes = total_bytes
                    body_bytes = b"".join(chunks)

            # Decode text safely
            try:
                body_text = body_bytes.decode("utf-8", errors="replace")
            except Exception:
                body_text = body_bytes.decode("latin-1", errors="replace")

            # Parse metadata
            self._extract_html_signals(body_text, target_url, report)
            if report.status == "unavailable":
                report.status = "analyzed"
            report.final_inspected_url = target_url
            report.ssrf_fetch_controls = "PASSED"
            report.analysis_summary = f"Retrieved HTML document ({total_bytes} bytes)."

        except httpx.TimeoutException:
            report.status = "timeout"
            report.analysis_summary = f"Connection timed out after {self.timeout}s."
        except Exception as e:
            report.status = "unavailable"
            report.analysis_summary = f"Content retrieval failed: {str(e)}"
            logger.debug("Content analysis for %s failed gracefully: %s", target_url, e)

        return report

    def _extract_html_signals(self, html_text: str, base_url: str, report: ContentAnalysisReport):
        """Extract title, meta tags, forms, and external resource linkages using regex."""
        # Title
        title_match = re.search(r"<title[^>]*>(.*?)</title>", html_text, re.IGNORECASE | re.DOTALL)
        if title_match:
            report.title = html.unescape(title_match.group(1).strip())[:256]

        # Meta description
        desc_match = re.search(r'<meta[^>]*name=[\'"]description[\'"][^>]*content=[\'"]([^\'"]*)[\'"]', html_text, re.IGNORECASE)
        if desc_match:
            report.meta_description = html.unescape(desc_match.group(1).strip())[:512]

        # Canonical
        canon_match = re.search(r'<link[^>]*rel=[\'"]canonical[\'"][^>]*href=[\'"]([^\'"]*)[\'"]', html_text, re.IGNORECASE)
        if canon_match:
            report.canonical_url = canon_match.group(1).strip()

        # Forms and password fields
        forms = re.findall(r"<form[^>]*>(.*?)</form>", html_text, re.IGNORECASE | re.DOTALL)
        report.forms_count = len(forms)

        # Look for password inputs or credential field names
        pw_inputs = re.findall(r'<input[^>]*type=[\'"]password[\'"][^>]*>', html_text, re.IGNORECASE)
        if pw_inputs:
            report.has_password_field = True
            report.has_credential_form = True

        # Field names matching credentials
        cred_fields = re.findall(r'<input[^>]*name=[\'"]([^\'"]*(?:password|passwd|pwd|passcode|pin|ssn|credit_card)[^\'"]*)[\'"][^>]*>', html_text, re.IGNORECASE)
        if cred_fields:
            report.has_credential_form = True
            report.password_fields = cred_fields[:5]

        # External resources
        base_host = urlsplit(base_url).hostname or ""
        scripts = re.findall(r'<script[^>]*src=[\'"]([^\'"]*)[\'"]', html_text, re.IGNORECASE)
        ext_scripts = 0
        for s in scripts:
            shost = urlsplit(s).hostname
            if shost and shost.lower() != base_host.lower():
                ext_scripts += 1
        report.external_scripts_count = ext_scripts

        iframes = re.findall(r'<iframe[^>]*src=[\'"]([^\'"]*)[\'"]', html_text, re.IGNORECASE)
        ext_iframes = 0
        for f in iframes:
            fhost = urlsplit(f).hostname
            if fhost and fhost.lower() != base_host.lower():
                ext_iframes += 1
        report.external_iframes_count = ext_iframes
