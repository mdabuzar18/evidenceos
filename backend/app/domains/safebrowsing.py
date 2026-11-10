import re
import logging
import json
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any, Union, Tuple
import httpx

from app.core.config import settings
from app.domains.validator import normalize_url
from app.domains.protobuf_codec import decode_search_urls_response

logger = logging.getLogger(__name__)

# Google-documented official test URLs for Safe Browsing
TEST_URL_MALWARE = "http://testsafebrowsing.appspot.com/apiv4/ANY_PLATFORM/MALWARE/URL/"
TEST_URL_PHISHING = "http://testsafebrowsing.appspot.com/apiv4/ANY_PLATFORM/SOCIAL_ENGINEERING/URL/"
TEST_URL_UNWANTED = "http://testsafebrowsing.appspot.com/apiv4/ANY_PLATFORM/UNWANTED_SOFTWARE/URL/"


class GoogleSafeBrowsingError(Exception):
    """Base exception for Google Safe Browsing API failures."""
    def __init__(self, message: str, status_code: Optional[int] = None):
        super().__init__(message)
        self.message = message
        self.status_code = status_code


class GoogleSafeBrowsingAuthError(GoogleSafeBrowsingError):
    """Raised when Google rejects authentication, credentials, or API enablement policy (HTTP 401/403)."""
    pass


class GoogleSafeBrowsingBadRequestError(GoogleSafeBrowsingError):
    """Raised when Google rejects request structure or query parameters (HTTP 400)."""
    pass


class GoogleSafeBrowsingQuotaError(GoogleSafeBrowsingError):
    """Raised when rate limit or quota is exceeded (HTTP 429)."""
    pass


class GoogleSafeBrowsingBadGatewayError(GoogleSafeBrowsingError):
    """Raised when upstream gateway returns HTTP 502."""
    pass


class GoogleSafeBrowsingServiceUnavailableError(GoogleSafeBrowsingError):
    """Raised when Google returns HTTP 503 Service Unavailable."""
    pass


class GoogleSafeBrowsingTimeoutError(GoogleSafeBrowsingError):
    """Base timeout error for Safe Browsing queries."""
    pass


class GoogleSafeBrowsingGatewayTimeoutError(GoogleSafeBrowsingTimeoutError):
    """Raised when upstream returns HTTP 504 Gateway Timeout or request expires."""
    pass


class GoogleSafeBrowsingConnectionTimeoutError(GoogleSafeBrowsingTimeoutError):
    """Raised when socket connection to Google endpoint times out."""
    pass


def sanitize_key_from_string(text: str, key: Optional[str] = None) -> str:
    """
    Sanitizes any occurrence of API keys or key query parameters from string.
    Ensures secrets are NEVER printed to logs, console, or exception messages.
    """
    if not text:
        return ""
    sanitized = text
    if key and key in sanitized:
        sanitized = sanitized.replace(key, "REDACTED_KEY")
    # Also strip any generic key= or &key= parameter
    sanitized = re.sub(r'([?&]key=)[^&]+', r'\1REDACTED_KEY', sanitized)
    return sanitized


def inspect_and_decode_response(response: httpx.Response, api_key: Optional[str] = None) -> Dict[str, Any]:
    """
    Safely inspects and decodes an HTTP response from Google Safe Browsing API:
    - HTTP status code
    - Content-Type header
    - Response encoding
    - Response body length
    - Whether the response is valid JSON
    
    Uses safe decoding with replacement handling so non-UTF-8 bytes never crash
    or mask HTTP status codes. Secrets like API keys are strictly redacted.
    """
    status_code = getattr(response, "status_code", 0)
    headers = getattr(response, "headers", {})
    content_type = headers.get("content-type", "") if hasattr(headers, "get") else ""
    encoding_attr = getattr(response, "encoding", None)
    encoding = encoding_attr if isinstance(encoding_attr, str) and encoding_attr else "utf-8"

    raw_content = getattr(response, "content", None)
    if isinstance(raw_content, bytes):
        raw_bytes = raw_content
    elif isinstance(raw_content, str):
        raw_bytes = raw_content.encode("utf-8")
    else:
        text_attr = getattr(response, "text", "")
        raw_bytes = text_attr.encode("utf-8") if isinstance(text_attr, str) else b""

    body_length = len(raw_bytes)

    # Safe decode with replacement handling
    decoded_text = ""
    try:
        decoded_text = raw_bytes.decode(encoding, errors="replace")
    except (LookupError, UnicodeDecodeError):
        decoded_text = raw_bytes.decode("utf-8", errors="replace")

    is_json = False
    parsed_json = None
    error_detail = None
    error_status = None
    error_code = status_code

    is_json_header = "json" in content_type.lower()
    trimmed_text = decoded_text.strip()
    looks_like_json = trimmed_text.startswith(("{", "["))

    if (is_json_header or looks_like_json) and trimmed_text:
        try:
            parsed_json = json.loads(trimmed_text)
            is_json = True
            if isinstance(parsed_json, dict):
                # Google standard error: {"error": {"code": 400, "message": "...", "status": "INVALID_ARGUMENT", "details": [...]}}
                err_block = parsed_json.get("error")
                if isinstance(err_block, dict):
                    error_detail = err_block.get("message")
                    error_status = err_block.get("status")
                    if "code" in err_block and isinstance(err_block["code"], int):
                        error_code = err_block["code"]
                elif isinstance(err_block, str):
                    error_detail = err_block
                elif "message" in parsed_json:
                    error_detail = str(parsed_json["message"])
        except (json.JSONDecodeError, TypeError, ValueError):
            is_json = False

    if not error_detail:
        if trimmed_text:
            error_detail = trimmed_text[:500]
        else:
            error_detail = f"HTTP {status_code} ({body_length} bytes received)"

    sanitized_detail = sanitize_key_from_string(error_detail, api_key)
    sanitized_text = sanitize_key_from_string(decoded_text, api_key)

    return {
        "status_code": status_code,
        "content_type": content_type,
        "encoding": encoding,
        "body_length": body_length,
        "is_json": is_json,
        "parsed_json": parsed_json,
        "error_message": sanitized_detail,
        "error_status": error_status,
        "error_code": error_code,
        "raw_text": sanitized_text,
    }


def _response_text(response: httpx.Response, api_key: Optional[str] = None) -> str:
    """Safe backward-compatibility helper returning the sanitized diagnostic error description."""
    info = inspect_and_decode_response(response, api_key)
    return info["error_message"]


class GoogleSafeBrowsingProvider:
    """
    Client adapter for Google Safe Browsing API v5 (urls.search).
    Official Reference:
    https://developers.google.com/safe-browsing/reference/rest/v5/urls/search

    Strictly uses the v5 REST endpoint (GET /v5/urls:search).
    Never uses deprecated v4 endpoints.
    Keeps API key exclusively on the backend.
    """
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout_sec: Optional[float] = None,
    ):
        self.api_key = api_key if api_key is not None else settings.GOOGLE_SAFE_BROWSING_API_KEY
        self.base_url = (base_url or settings.GOOGLE_SAFE_BROWSING_BASE_URL).rstrip("/")
        self.timeout_sec = float(timeout_sec if timeout_sec is not None else settings.GOOGLE_SAFE_BROWSING_TIMEOUT_SEC)
        
        # Rigorous separation of provider connectivity semantics
        self.credentials_configured: bool = bool(self.api_key and self.api_key.strip())
        self.connectivity_tested: bool = False
        self.connectivity_status: str = "UNCONFIGURED" if not self.credentials_configured else "UNTESTED"
        self.last_successful_connectivity: Optional[datetime] = None
        self.last_connectivity_error: Optional[str] = None
        self.last_connectivity_timestamp: Optional[datetime] = None

        # URL Lookup state
        self.last_lookup_status: str = "IDLE"
        self.last_lookup_url: Optional[str] = None
        self.last_lookup_timestamp: Optional[datetime] = None
        self.last_lookup_error: Optional[str] = None

        # Backwards-compatibility state attributes
        self.last_request_status: str = "UNTESTED" if self.credentials_configured else "UNCONFIGURED"
        self.last_successful_check: Optional[datetime] = None
        self.last_error_message: Optional[str] = None
        self.last_error_timestamp: Optional[datetime] = None
        
        self._last_status = "configured" if self.credentials_configured else "unconfigured"
        self._last_check_time: Optional[datetime] = None

    def _record_error(self, err_type: str, err_msg: str, is_connectivity_test: bool = False) -> None:
        """Internal helper to record lookup vs connectivity error state cleanly."""
        now_utc = datetime.now(timezone.utc)
        self.last_lookup_status = err_type
        self.last_lookup_error = err_msg
        self.last_lookup_timestamp = now_utc

        self.last_request_status = err_type
        self.last_error_message = err_msg
        self.last_error_timestamp = now_utc

        if is_connectivity_test:
            self.connectivity_tested = True
            self.connectivity_status = err_type
            self.last_connectivity_error = err_msg
            self.last_connectivity_timestamp = now_utc
            self._last_status = "connection_failed"

    def _record_success(self, is_connectivity_test: bool = False) -> None:
        """Internal helper to record lookup vs connectivity success state cleanly."""
        now_utc = datetime.now(timezone.utc)
        self.last_lookup_status = "SUCCESS"
        self.last_lookup_error = None
        self.last_lookup_timestamp = now_utc

        self.last_request_status = "SUCCESS"
        self.last_successful_check = now_utc
        self.last_error_message = None
        self.last_error_timestamp = None
        self._last_status = "connection_successful"
        self._last_check_time = now_utc

        if is_connectivity_test:
            self.connectivity_tested = True
            self.connectivity_status = "SUCCESS"
            self.last_successful_connectivity = now_utc
            self.last_connectivity_error = None
            self.last_connectivity_timestamp = now_utc

    def get_status(self) -> str:
        """
        Returns the operational connectivity status:
        - 'unconfigured': No credentials provided
        - 'configured': Credentials provided, connectivity not yet verified by live request
        - 'connection_successful': Connectivity test succeeded with HTTP 200
        - 'connection_timeout': Connectivity test timed out
        - 'connection_failed': Connectivity test rejected (auth, network, bad gateway)
        - 'quota_exceeded': Rate limit hit (HTTP 429)
        """
        if not self.credentials_configured:
            return "unconfigured"
        status_to_check = self.connectivity_status if self.connectivity_tested else self.last_request_status
        if status_to_check == "SUCCESS":
            return "connection_successful"
        if status_to_check in ("TIMEOUT", "GATEWAY_TIMEOUT", "CONNECTION_TIMEOUT"):
            return "connection_timeout"
        if status_to_check in ("AUTH_ERROR", "CONNECTION_FAILED", "BAD_REQUEST", "BAD_GATEWAY", "SERVICE_UNAVAILABLE"):
            return "connection_failed"
        if status_to_check in ("QUOTA_EXCEEDED", "RATE_LIMITED"):
            return "quota_exceeded"
        return "configured"

    def get_masked_key(self) -> str:
        """
        Returns a securely masked representation of the API key (e.g. AIza...l_Uo).
        NEVER returns the raw unmasked key.
        """
        if not self.api_key or not self.api_key.strip():
            return "Not Configured"
        k = self.api_key.strip()
        if len(k) > 8:
            return f"{k[:4]}...{k[-4:]}"
        return "********"

    def search_urls(
        self,
        urls: Union[List[str], str],
        client: Optional[httpx.Client] = None,
        is_connectivity_test: bool = False,
        alt: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Executes Google Safe Browsing API v5 urls:search query.

        HTTP Request: GET https://safebrowsing.googleapis.com/v5/urls:search

        Parameters:
            urls: A single URL string or a list of up to 50 URLs to inspect.
            client: Optional httpx.Client to reuse for requests.
            is_connectivity_test: Whether this query is dedicated to testing provider reachability.
            alt: Optional explicit response format (e.g. 'json'). When omitted, defaults to protobuf.

        Returns:
            Dict containing:
                - is_safe: False for a returned threat match, None when no match is known
                - threat_count: int
                - threats: list of threat match dicts
                - threat_types: list of unique threat type strings (e.g. MALWARE, SOCIAL_ENGINEERING)
                - cache_duration: str (e.g. '300s')
                - checked_urls: list of requested URLs
                - provider: 'google_safe_browsing_v5'
                - retrieved_at: ISO timestamp
        """
        if not self.api_key or not self.api_key.strip():
            raise GoogleSafeBrowsingAuthError(
                "Google Safe Browsing API key is not configured in backend environment."
            )

        if isinstance(urls, str):
            url_list = [normalize_url(urls)]
        else:
            url_list = [normalize_url(u) for u in urls if u and u.strip()]

        if not url_list:
            raise GoogleSafeBrowsingError("No URLs provided for Safe Browsing lookup.")

        if len(url_list) > 50:
            raise GoogleSafeBrowsingError(
                f"Too many URLs requested ({len(url_list)}). Google Safe Browsing v5 permits max 50 URLs."
            )

        endpoint_url = f"{self.base_url}/urls:search"

        # Build query parameters according to official Google Safe Browsing API v5 specification:
        # Repeated parameter 'urls' (NOT 'urls[]') and API key.
        query_params: List[Tuple[str, str]] = [("urls", u) for u in url_list]
        query_params.append(("key", self.api_key.strip()))

        if alt:
            query_params.append(("alt", alt.strip()))

        headers = {
            "Accept": "application/json, */*;q=0.5" if (alt and alt.lower() == "json") else "application/x-protobuf, application/octet-stream, application/json;q=0.5, */*;q=0.1",
            "x-goog-api-key": self.api_key.strip(),
        }

        should_close_client = False
        if client is None:
            client = httpx.Client(timeout=self.timeout_sec)
            should_close_client = True

        try:
            resp = None
            for attempt in range(2):
                try:
                    resp = client.get(
                        endpoint_url,
                        params=query_params,
                        headers=headers,
                    )
                except (httpx.TimeoutException, httpx.ConnectError):
                    if attempt == 1:
                        raise
                    continue
                if resp.status_code >= 500 and attempt == 0:
                    continue
                break
            assert resp is not None

            # Safe diagnostic response inspection (safe replacement decode, valid JSON test)
            info = inspect_and_decode_response(resp, self.api_key)

            if resp.status_code == 400:
                if "API key not valid" in info["error_message"] or info.get("error_status") in ("API_KEY_INVALID", "UNAUTHENTICATED"):
                    err_msg = f"Google Safe Browsing API key rejected (HTTP 400): {info['error_message']}"
                    self._record_error("AUTH_ERROR", err_msg, is_connectivity_test)
                    raise GoogleSafeBrowsingAuthError(err_msg, status_code=400)
                err_msg = f"Google Safe Browsing bad request (HTTP 400): {info['error_message']}"
                self._record_error("BAD_REQUEST", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingBadRequestError(err_msg, status_code=400)

            if resp.status_code in (401, 403):
                err_msg = (
                    f"Google Safe Browsing access denied (HTTP {resp.status_code}): {info['error_message']}. "
                    "Possible causes: "
                    "(1) Safe Browsing API is not enabled in your Google Cloud Console project (APIs & Services > Library > Safe Browsing API). "
                    "(2) API Key Restrictions restrict this key by IP address, HTTP referrer, or allowed API service. "
                    "(3) Google Cloud project billing or quota policy constraints."
                )
                self._record_error("AUTH_ERROR", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingAuthError(err_msg, status_code=resp.status_code)

            if resp.status_code == 429:
                err_msg = f"Google Safe Browsing API rate limit or quota exceeded (HTTP 429): {info['error_message']}"
                self._record_error("RATE_LIMITED", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingQuotaError(err_msg, status_code=429)

            if resp.status_code == 502:
                err_msg = f"Google Safe Browsing upstream bad gateway (HTTP 502): {info['error_message']}"
                self._record_error("BAD_GATEWAY", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingBadGatewayError(err_msg, status_code=502)

            if resp.status_code == 503:
                err_msg = f"Google Safe Browsing service temporarily unavailable (HTTP 503): {info['error_message']}"
                self._record_error("SERVICE_UNAVAILABLE", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingServiceUnavailableError(err_msg, status_code=503)

            if resp.status_code == 504:
                err_msg = f"Google Safe Browsing gateway timeout (HTTP 504): {info['error_message']}"
                self._record_error("GATEWAY_TIMEOUT", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingGatewayTimeoutError(err_msg, status_code=504)

            if resp.status_code != 200:
                err_msg = f"Google Safe Browsing request failed with HTTP {resp.status_code}: {info['error_message']}"
                self._record_error("CONNECTION_FAILED", err_msg, is_connectivity_test)
                raise GoogleSafeBrowsingError(err_msg, status_code=resp.status_code)

            # Success HTTP 200: decode response payload (Protobuf or JSON)
            resp_headers = getattr(resp, "headers", {})
            content_type = resp_headers.get("content-type", "").lower() if hasattr(resp_headers, "get") else ""

            raw_bytes = b""
            raw_content = getattr(resp, "content", None)
            if isinstance(raw_content, bytes):
                raw_bytes = raw_content
            elif isinstance(getattr(resp, "text", None), str):
                raw_bytes = resp.text.encode("utf-8")

            data: Dict[str, Any] = {}
            # Google Safe Browsing v5 official endpoint returns binary Protocol Buffer.
            # Fall back to JSON if Content-Type or payload is JSON.
            is_json = "json" in content_type or (len(raw_bytes.strip()) > 0 and raw_bytes.strip()[:1] in (b"{", b"["))

            if is_json:
                try:
                    decoded_str = raw_bytes.decode("utf-8", errors="strict")
                    data = json.loads(decoded_str)
                except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as exc:
                    self._record_error("CONNECTION_FAILED", "Google Safe Browsing returned a malformed JSON response.", is_connectivity_test)
                    raise GoogleSafeBrowsingError("Google Safe Browsing returned a malformed JSON response.", status_code=502) from exc
            else:
                try:
                    data = decode_search_urls_response(raw_bytes)
                except Exception as pb_exc:
                    # Fallback check if it was JSON after all
                    try:
                        decoded_str = raw_bytes.decode("utf-8", errors="strict")
                        data = json.loads(decoded_str)
                    except Exception:
                        self._record_error("CONNECTION_FAILED", f"Google Safe Browsing returned a malformed protobuf response: {pb_exc}", is_connectivity_test)
                        raise GoogleSafeBrowsingError(f"Google Safe Browsing returned a malformed protobuf response: {pb_exc}", status_code=502) from pb_exc

            if not isinstance(data, dict):
                self._record_error("CONNECTION_FAILED", "Google Safe Browsing returned an unexpected response structure.", is_connectivity_test)
                raise GoogleSafeBrowsingError("Google Safe Browsing returned a malformed JSON response.", status_code=502)

            threats = data.get("threats", [])
            if threats is None:
                threats = []
            if not isinstance(threats, list):
                self._record_error("CONNECTION_FAILED", "Google Safe Browsing returned malformed threat data.", is_connectivity_test)
                raise GoogleSafeBrowsingError("Google Safe Browsing returned malformed threat data.", status_code=502)
            for threat in threats:
                if not isinstance(threat, dict):
                    self._record_error("CONNECTION_FAILED", "Google Safe Browsing returned malformed threat data.", is_connectivity_test)
                    raise GoogleSafeBrowsingError("Google Safe Browsing returned malformed threat data.", status_code=502)
                raw_types = threat.get("threatTypes")
                if raw_types is None:
                    raw_types = threat.get("threat_types", [])
                if not isinstance(raw_types, list) or any(not isinstance(item, str) for item in raw_types):
                    self._record_error("CONNECTION_FAILED", "Google Safe Browsing returned malformed threat data.", is_connectivity_test)
                    raise GoogleSafeBrowsingError("Google Safe Browsing returned malformed threat data.", status_code=502)

            threat_types: List[str] = []
            for t in threats:
                if isinstance(t, dict):
                    tts = t.get("threatTypes") or t.get("threat_types") or []
                    for item in tts:
                        if item not in threat_types:
                            threat_types.append(str(item))

            cache_duration = data.get("cacheDuration") or data.get("cache_duration") or "300s"

            is_safe = False if threats else None
            self._record_success(is_connectivity_test)

            canonical_state = "THREAT_MATCH_FOUND" if threats else "NO_KNOWN_THREAT_MATCH"

            return {
                "is_safe": is_safe,
                "result_state": "KNOWN_THREAT" if threats else "NO_MATCH_FOUND",
                "canonical_state": canonical_state,
                "threat_count": len(threats),
                "threats": threats,
                "threat_types": threat_types,
                "cache_duration": cache_duration,
                "checked_urls": url_list,
                "provider": "google_safe_browsing_v5",
                "raw_response": data,
                "http_status": 200,
                "retrieved_at": self._last_check_time.isoformat() if self._last_check_time else datetime.now(timezone.utc).isoformat(),
            }

        except httpx.ConnectTimeout as ct:
            err_msg = "Connection to Google Safe Browsing timed out"
            self._record_error("CONNECTION_TIMEOUT", err_msg, is_connectivity_test)
            raise GoogleSafeBrowsingConnectionTimeoutError(err_msg, status_code=504) from ct
        except httpx.TimeoutException as te:
            err_msg = f"Safe Browsing API request timed out after {self.timeout_sec} seconds"
            self._record_error("GATEWAY_TIMEOUT", err_msg, is_connectivity_test)
            raise GoogleSafeBrowsingGatewayTimeoutError(err_msg, status_code=504) from te
        except httpx.ConnectError as ce:
            err_msg = f"Google Safe Browsing network connection failed: {sanitize_key_from_string(str(ce), self.api_key)}"
            self._record_error("CONNECTION_TIMEOUT", err_msg, is_connectivity_test)
            raise GoogleSafeBrowsingConnectionTimeoutError(err_msg, status_code=504) from ce
        finally:
            if should_close_client:
                client.close()

    def check_url(
        self,
        url: str,
        client: Optional[httpx.Client] = None,
    ) -> Dict[str, Any]:
        """Convenience single URL checker."""
        target = normalize_url(url)
        return self.search_urls([target], client=client)

    def test_connectivity(self, client: Optional[httpx.Client] = None) -> Dict[str, Any]:
        """
        Actively checks live connectivity against Google Safe Browsing API v5.
        Returns structured connectivity metadata without raising exceptions.
        """
        now = datetime.now(timezone.utc)
        if not self.credentials_configured:
            self.connectivity_status = "UNCONFIGURED"
            self.last_connectivity_timestamp = now
            return {
                "connected": False,
                "status": "UNCONFIGURED",
                "message": "Google Safe Browsing API key is not configured in backend/.env.",
                "timestamp": now.isoformat(),
            }
        try:
            res = self.search_urls(["https://example.com/"], client=client, is_connectivity_test=True)
            return {
                "connected": True,
                "status": "SUCCESS",
                "http_status": 200,
                "message": "Live connectivity to Google Safe Browsing API v5 verified successfully.",
                "last_successful_check": self.last_successful_connectivity.isoformat() if self.last_successful_connectivity else None,
                "timestamp": now.isoformat(),
            }
        except GoogleSafeBrowsingTimeoutError as te:
            return {
                "connected": False,
                "status": "TIMEOUT",
                "http_status": 504,
                "message": str(te),
                "timestamp": now.isoformat(),
            }
        except GoogleSafeBrowsingAuthError as ae:
            return {
                "connected": False,
                "status": "AUTH_ERROR",
                "http_status": ae.status_code or 403,
                "message": str(ae),
                "timestamp": now.isoformat(),
            }
        except Exception as exc:
            return {
                "connected": False,
                "status": "CONNECTION_FAILED",
                "http_status": getattr(exc, "status_code", 502),
                "message": sanitize_key_from_string(str(exc), self.api_key),
                "timestamp": now.isoformat(),
            }
