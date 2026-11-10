"""URL parsing, validation and Google Safe Browsing canonicalization.

Google's v5 service accepts URLs, so cache identity must include the complete
canonical URL rather than only its hostname.
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse

import idna


_ALLOWED_SCHEMES = {"http", "https"}
_SCHEME_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.I)


def is_ip_address(host_str: str) -> bool:
    try:
        ipaddress.ip_address(host_str.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_url(raw_input: str) -> str:
    """Return a validated, canonical HTTP(S) URL suitable for v5 lookup.

    Bare hostnames are interpreted as HTTPS. Fragments are discarded (they
    are not sent to Safe Browsing); path and query are retained.
    """
    if not isinstance(raw_input, str) or not raw_input.strip():
        raise ValueError("URL input cannot be empty.")
    candidate = raw_input.strip()
    if len(candidate) > 8192 or any(ord(c) < 32 or ord(c) == 127 for c in candidate):
        raise ValueError("URL is malformed or exceeds the supported length.")
    candidate = candidate.replace("\t", "").replace("\r", "").replace("\n", "")

    # Automatically bracket bare IPv6 addresses without scheme (e.g. 2001:db8::1 or 2001:db8::1/path)
    if not candidate.startswith("//") and not _SCHEME_PREFIX.match(candidate):
        potential_host = candidate.split("/")[0].split("?")[0].split("#")[0]
        if potential_host.count(":") >= 2 and not potential_host.startswith("["):
            try:
                addr = ipaddress.ip_address(potential_host)
                if addr.version == 6:
                    candidate = f"[{addr.compressed}]{candidate[len(potential_host):]}"
            except ValueError:
                pass

    if not candidate.startswith("//"):
        scheme_match = _SCHEME_PREFIX.match(candidate)
        if scheme_match:
            candidate_scheme = scheme_match.group(0)[:-1].lower()
            remainder = candidate[scheme_match.end():]
            has_separator = remainder.startswith("//")
            if has_separator and candidate_scheme not in _ALLOWED_SCHEMES:
                raise ValueError(f"Unsupported URL scheme '{candidate_scheme}'. Only HTTP and HTTPS are supported.")
            if not has_separator:
                looks_like_domain_port = remainder[:1].isdigit() and "." in candidate_scheme
                if candidate_scheme in _ALLOWED_SCHEMES and not looks_like_domain_port:
                    raise ValueError("HTTP and HTTPS URLs must use // before the hostname.")
                if candidate_scheme not in _ALLOWED_SCHEMES and not looks_like_domain_port:
                    raise ValueError(f"Unsupported URL scheme '{candidate_scheme}'. Only HTTP and HTTPS are supported.")
                candidate = "https://" + candidate
    if not urllib.parse.urlsplit(candidate).scheme:
        candidate = "https://" + candidate

    try:
        parts = urllib.parse.urlsplit(candidate)
        if parts.scheme.lower() not in _ALLOWED_SCHEMES:
            raise ValueError("Only HTTP and HTTPS URLs are supported.")
        if not parts.netloc or parts.username is not None or parts.password is not None:
            raise ValueError("URL must contain a hostname and cannot include user credentials.")
        host = parts.hostname
        if not host:
            raise ValueError("URL does not contain a valid hostname.")
        port = parts.port  # validates malformed and out-of-range ports
    except (ValueError, UnicodeError) as exc:
        raise ValueError(f"Malformed URL: {exc}") from exc

    host = host.rstrip(".").lstrip(".")
    if not host:
        raise ValueError("URL does not contain a valid hostname.")
    try:
        if "%" in host:
            raise ValueError("IPv6 zone identifiers are not valid public URL hosts.")
        address = ipaddress.ip_address(host)
        canonical_host = address.compressed.lower()
        if address.version == 6:
            canonical_host = f"[{canonical_host}]"
    except ValueError:
        # Google canonicalization collapses repeated dots. IDNA UTS #46 also
        # handles Unicode labels and already encoded xn-- labels consistently.
        host = re.sub(r"\.+", ".", host)
        try:
            canonical_host = idna.encode(host, uts46=True, std3_rules=True).decode("ascii").lower()
        except (idna.IDNAError, UnicodeError) as exc:
            raise ValueError(f"Invalid internationalized hostname: {exc}") from exc
        if len(canonical_host) > 253 or any(not _HOST_LABEL.fullmatch(label) for label in canonical_host.split(".")):
            raise ValueError("URL contains an invalid hostname.")
        if "." not in canonical_host:
            raise ValueError("URL must contain a fully qualified public hostname or an IP address.")

    authority = canonical_host + (f":{port}" if port is not None else "")

    # Google asks clients to unescape repeatedly before canonicalization.
    # Invalid escapes are retained and escaped as a literal percent below.
    path_and_query = parts.path or "/"
    path_and_query += ("?" + parts.query) if parts.query else ""
    previous = None
    while previous != path_and_query and re.search(r"%[0-9a-fA-F]{2}", path_and_query):
        previous = path_and_query
        path_and_query = urllib.parse.unquote(path_and_query, errors="strict")
    path, separator, query = path_and_query.partition("?")

    # Resolve dot segments and repeated slashes in path only.
    path = re.sub(r"/{2,}", "/", path)
    segments: list[str] = []
    for segment in path.split("/"):
        if segment == ".":
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)
    path = "/".join(segments) or "/"
    if not path.startswith("/"):
        path = "/" + path

    # Preserve URL delimiters and query ordering; encode unsafe bytes with
    # uppercase escapes, as specified by Google.
    path = urllib.parse.quote(path, safe="/%:@!$&'()*+,;=-._~")
    query = urllib.parse.quote(query, safe="/?@!$&'()*+,;=:-._~[]") if separator else ""
    return urllib.parse.urlunsplit((parts.scheme.lower(), authority, path, query, ""))


def validate_and_normalize_domain(raw_input: str) -> str:
    """Compatibility helper returning the normalized hostname (including IPs)."""
    parsed = urllib.parse.urlsplit(normalize_url(raw_input))
    return parsed.hostname or ""
