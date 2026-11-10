from unittest.mock import patch, MagicMock
import pytest
from fastapi.testclient import TestClient
import httpx

from app.main import app
from app.core.config import settings
from app.domains.safebrowsing import (
    GoogleSafeBrowsingProvider,
    GoogleSafeBrowsingError,
    GoogleSafeBrowsingAuthError,
    GoogleSafeBrowsingBadRequestError,
    GoogleSafeBrowsingQuotaError,
    GoogleSafeBrowsingBadGatewayError,
    GoogleSafeBrowsingTimeoutError,
    GoogleSafeBrowsingGatewayTimeoutError,
    GoogleSafeBrowsingConnectionTimeoutError,
    sanitize_key_from_string,
    TEST_URL_MALWARE,
    TEST_URL_PHISHING,
    TEST_URL_UNWANTED,
)
from app.domains.protobuf_codec import (
    encode_search_urls_response,
    decode_search_urls_response,
)


# -----------------------------------------------------------------------------
# 1. Environment Variable & Key Masking Tests
# -----------------------------------------------------------------------------

def test_google_safe_browsing_env_key_loaded():
    """Verify backend loads GOOGLE_SAFE_BROWSING_API_KEY from backend/.env."""
    assert hasattr(settings, "GOOGLE_SAFE_BROWSING_API_KEY")
    assert isinstance(settings.GOOGLE_SAFE_BROWSING_API_KEY, str)
    # The user has configured the key in backend/.env
    assert len(settings.GOOGLE_SAFE_BROWSING_API_KEY) > 0


def test_provider_status_and_masked_key_security():
    """Verify API key is exclusively on backend and never exposed unmasked."""
    provider = GoogleSafeBrowsingProvider()
    masked = provider.get_masked_key()

    assert "..." in masked or masked == "********"
    # Security rule: masked string must NEVER equal raw key
    assert masked != settings.GOOGLE_SAFE_BROWSING_API_KEY
    assert provider.get_status() == "configured"


def test_unconfigured_provider_handling():
    """Verify behavior when API key is missing."""
    empty_provider = GoogleSafeBrowsingProvider(api_key="")
    assert empty_provider.get_status() == "unconfigured"
    assert empty_provider.get_masked_key() == "Not Configured"

    with pytest.raises(GoogleSafeBrowsingAuthError, match="not configured"):
        empty_provider.search_urls("https://example.com")


def test_sanitize_key_from_string():
    """Verify secret sanitization helper strictly redacts API keys."""
    raw_key = "AIzaSySecretTestKey123456789"
    leak_string = f"Error calling https://safebrowsing.googleapis.com/v5/urls:search?urls=http://test.com&key={raw_key}"

    sanitized = sanitize_key_from_string(leak_string, raw_key)
    assert raw_key not in sanitized
    assert "REDACTED_KEY" in sanitized


# -----------------------------------------------------------------------------
# 2. Google-Documented Safe Browsing Test URLs
# -----------------------------------------------------------------------------

@patch("httpx.Client.get")
def test_malware_test_url_detection(mock_get):
    """Test official malware test URL: testsafebrowsing.appspot.com ... MALWARE."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"threats": [{"url": "' + TEST_URL_MALWARE + '", "threatTypes": ["MALWARE"]}], "cacheDuration": "300s"}'
    mock_resp.json.return_value = {
        "threats": [
            {
                "url": TEST_URL_MALWARE,
                "threatTypes": ["MALWARE"],
            }
        ],
        "cacheDuration": "300s",
    }
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls(TEST_URL_MALWARE)

    assert res["is_safe"] is False
    assert res["threat_count"] == 1
    assert "MALWARE" in res["threat_types"]
    assert res["provider"] == "google_safe_browsing_v5"

    # Verify official v5 endpoint was called, NOT deprecated v4
    called_url = mock_get.call_args[0][0]
    assert "/v5/urls:search" in called_url
    assert "/v4/" not in called_url


@patch("httpx.Client.get")
def test_phishing_test_url_detection(mock_get):
    """Test official phishing test URL: testsafebrowsing.appspot.com ... SOCIAL_ENGINEERING."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"threats": [{"url": "' + TEST_URL_PHISHING + '", "threatTypes": ["SOCIAL_ENGINEERING"]}], "cacheDuration": "300s"}'
    mock_resp.json.return_value = {
        "threats": [
            {
                "url": TEST_URL_PHISHING,
                "threatTypes": ["SOCIAL_ENGINEERING"],
            }
        ],
        "cacheDuration": "300s",
    }
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls(TEST_URL_PHISHING)

    assert res["is_safe"] is False
    assert "SOCIAL_ENGINEERING" in res["threat_types"]


@patch("httpx.Client.get")
def test_unwanted_software_test_url_detection(mock_get):
    """Test official unwanted software test URL: testsafebrowsing.appspot.com ... UNWANTED_SOFTWARE."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"threats": [{"url": "' + TEST_URL_UNWANTED + '", "threatTypes": ["UNWANTED_SOFTWARE"]}], "cacheDuration": "300s"}'
    mock_resp.json.return_value = {
        "threats": [
            {
                "url": TEST_URL_UNWANTED,
                "threatTypes": ["UNWANTED_SOFTWARE"],
            }
        ],
        "cacheDuration": "300s",
    }
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls(TEST_URL_UNWANTED)

    assert res["is_safe"] is False
    assert "UNWANTED_SOFTWARE" in res["threat_types"]


@patch("httpx.Client.get")
def test_clean_safe_url(mock_get):
    """Test safe benign URL returning empty threat list."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"cacheDuration": "300s"}'
    mock_resp.json.return_value = {"cacheDuration": "300s"}
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.check_url("example.com")

    assert res["is_safe"] is None
    assert res["result_state"] == "NO_MATCH_FOUND"
    assert res["threat_count"] == 0
    assert res["threat_types"] == []
    assert res["checked_urls"] == ["https://example.com/"]


# -----------------------------------------------------------------------------
# 3. Timeout and Error Handling Tests
# -----------------------------------------------------------------------------

@patch("httpx.Client.get")
def test_timeout_handling(mock_get):
    mock_get.side_effect = httpx.ReadTimeout("Request timed out")

    provider = GoogleSafeBrowsingProvider(api_key="mock_key", timeout_sec=2.0)
    with pytest.raises(GoogleSafeBrowsingTimeoutError, match="timed out"):
        provider.check_url("https://slow-response.com")


@patch("httpx.Client.get")
def test_quota_exceeded_handling(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 429
    mock_resp.text = "Quota exceeded"
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    with pytest.raises(GoogleSafeBrowsingQuotaError, match="HTTP 429"):
        provider.check_url("https://rate-limit.com")


@patch("httpx.Client.get")
def test_auth_or_policy_error_handling(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 403
    mock_resp.text = "Request to GET /v5/urls:search on safebrowsing.googleapis.com not allowed by policy"
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    with pytest.raises(GoogleSafeBrowsingAuthError) as exc_info:
        provider.check_url("https://policy-check.com")
    assert "access denied (HTTP 403)" in str(exc_info.value)
    assert "Google Cloud Console" in str(exc_info.value)


# -----------------------------------------------------------------------------
# 4. FastAPI Endpoints Tests
# -----------------------------------------------------------------------------

def test_api_safebrowsing_status_keeps_key_exclusive_on_backend():
    client = TestClient(app)
    response = client.get("/api/v1/domains/safebrowsing/status")
    assert response.status_code == 200
    data = response.json()
    assert data["provider_name"] == "google_safe_browsing_v5"
    assert "masked_api_key" in data
    # The raw secret must NEVER be returned in response
    if settings.GOOGLE_SAFE_BROWSING_API_KEY:
        assert data["masked_api_key"] != settings.GOOGLE_SAFE_BROWSING_API_KEY
        assert "..." in data["masked_api_key"]
    assert "malware" in data["test_urls"]


@patch("httpx.Client.get")
def test_api_safebrowsing_lookup_endpoint(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = '{"threats": [{"url": "http://evil.com", "threatTypes": ["MALWARE"]}], "cacheDuration": "300s"}'
    mock_resp.json.return_value = {
        "threats": [{"url": "http://evil.com", "threatTypes": ["MALWARE"]}],
        "cacheDuration": "300s",
    }
    mock_get.return_value = mock_resp

    client = TestClient(app)
    response = client.post("/api/v1/domains/safebrowsing/lookup", json={"url": "http://evil.com"})
    assert response.status_code == 200
    data = response.json()
    assert data["is_safe"] is False
    assert data["threat_count"] == 1
    assert "MALWARE" in data["threat_types"]


# -----------------------------------------------------------------------------
# 5. Protocol Buffer Wire-Format & Separation of Semantics Tests
# -----------------------------------------------------------------------------

@patch("httpx.Client.get")
def test_binary_protobuf_threat_response_decoding(mock_get):
    """Verifies that actual binary protobuf responses from v5 endpoint are correctly decoded."""
    # Encode genuine wire-format protobuf payload
    pb_bytes = encode_search_urls_response(
        threats=[
            {
                "url": "https://compromised-site.example.org/payload.exe",
                "threatTypes": ["MALWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            }
        ],
        cache_duration_sec=600,
    )

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/x-protobuf"}
    mock_resp.content = pb_bytes
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls("https://compromised-site.example.org/payload.exe")

    assert res["is_safe"] is False
    assert res["threat_count"] == 1
    assert "MALWARE" in res["threat_types"]
    assert "POTENTIALLY_HARMFUL_APPLICATION" in res["threat_types"]
    assert res["cache_duration"] == "600s"
    assert res["canonical_state"] == "THREAT_MATCH_FOUND"
    assert res["result_state"] == "KNOWN_THREAT"


@patch("httpx.Client.get")
def test_binary_protobuf_clean_response_decoding(mock_get):
    """Verifies clean binary protobuf response (empty threats list) returns safe=None."""
    pb_bytes = encode_search_urls_response(threats=[], cache_duration_sec=300)

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/octet-stream"}
    mock_resp.content = pb_bytes
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls("https://clean-site.example.org/")

    assert res["is_safe"] is None
    assert res["threat_count"] == 0
    assert res["threat_types"] == []
    assert res["canonical_state"] == "NO_KNOWN_THREAT_MATCH"
    assert res["result_state"] == "NO_MATCH_FOUND"


@patch("httpx.Client.get")
def test_unsupported_format_http_400_handling(mock_get):
    """Verifies HTTP 400 Unsupported Output Format raises GoogleSafeBrowsingBadRequestError."""
    mock_resp = MagicMock()
    mock_resp.status_code = 400
    mock_resp.headers = {"content-type": "application/json"}
    mock_resp.content = b'{"error": {"code": 400, "message": "Unsupported Output Format", "status": "INVALID_ARGUMENT"}}'
    mock_resp.text = '{"error": {"code": 400, "message": "Unsupported Output Format", "status": "INVALID_ARGUMENT"}}'
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    with pytest.raises(GoogleSafeBrowsingBadRequestError) as exc_info:
        provider.search_urls("https://example.com/")

    assert "Unsupported Output Format" in str(exc_info.value)
    assert exc_info.value.status_code == 400


@patch("httpx.Client.get")
def test_malformed_protobuf_binary_raises_502(mock_get):
    """Verifies corrupted/truncated binary stream raises GoogleSafeBrowsingError with 502 Bad Gateway."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/x-protobuf"}
    mock_resp.content = b"\x0a\xff\xff\x01\x02"  # Truncated protobuf wire bytes
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    with pytest.raises(GoogleSafeBrowsingError) as exc_info:
        provider.search_urls("https://example.com/")

    assert exc_info.value.status_code == 502
    assert "malformed protobuf response" in str(exc_info.value)


@patch("httpx.Client.get")
def test_provider_connectivity_state_strictly_separated_from_url_lookup(mock_get):
    """
    Verifies that URL lookups do NOT corrupt or overwrite the provider's
    connectivity testing state, preventing mixed 400 and 200 result bugs.
    """
    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    assert provider.connectivity_tested is False
    assert provider.connectivity_status == "UNTESTED"

    # 1. Successful connection test
    clean_pb = encode_search_urls_response(threats=[], cache_duration_sec=300)
    mock_resp_clean = MagicMock()
    mock_resp_clean.status_code = 200
    mock_resp_clean.headers = {"content-type": "application/x-protobuf"}
    mock_resp_clean.content = clean_pb
    mock_get.return_value = mock_resp_clean

    test_res = provider.test_connectivity()
    assert test_res["connected"] is True
    assert test_res["status"] == "SUCCESS"
    assert provider.connectivity_tested is True
    assert provider.connectivity_status == "SUCCESS"
    assert provider.last_successful_connectivity is not None

    # 2. Subsequent URL lookup returns a 400 error (e.g. invalid query)
    mock_resp_err = MagicMock()
    mock_resp_err.status_code = 400
    mock_resp_err.headers = {"content-type": "application/json"}
    mock_resp_err.content = b'{"error": {"code": 400, "message": "Bad Query Parameter", "status": "INVALID_ARGUMENT"}}'
    mock_get.return_value = mock_resp_err

    with pytest.raises(GoogleSafeBrowsingBadRequestError):
        provider.search_urls("https://some-url.com/")

    # Crucial assertion: URL lookup failure must NOT overwrite connectivity status
    assert provider.last_lookup_status == "BAD_REQUEST"
    assert provider.connectivity_status == "SUCCESS"
    assert provider.last_successful_connectivity is not None


@patch("httpx.Client.get")
def test_search_urls_alt_json_parameter_and_parsing(mock_get):
    """Verifies that alt='json' sets query param, Accept header, and parses json schema."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/json; charset=UTF-8"}
    mock_resp.content = b'{"threats": [{"url": "https://bad.example.com", "threatTypes": ["SOCIAL_ENGINEERING"]}], "cacheDuration": "600s"}'
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls("https://bad.example.com", alt="json")

    # Verify call parameters
    args, kwargs = mock_get.call_args
    assert ("alt", "json") in kwargs["params"]
    assert "application/json" in kwargs["headers"]["Accept"]

    # Verify parsed payload
    assert res["is_safe"] is False
    assert res["threat_count"] == 1
    assert "SOCIAL_ENGINEERING" in res["threat_types"]
    assert res["cache_duration"] == "600s"
    assert res["canonical_state"] == "THREAT_MATCH_FOUND"


@patch("httpx.Client.get")
def test_search_urls_snake_case_fields_fallback(mock_get):
    """Verifies snake_case threat_types and cache_duration fallback parsing."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/json"}
    mock_resp.content = b'{"threats": [{"url": "https://malware.org", "threat_types": ["MALWARE"]}], "cache_duration": "450s"}'
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    res = provider.search_urls("https://malware.org")

    assert res["is_safe"] is False
    assert res["threat_count"] == 1
    assert "MALWARE" in res["threat_types"]
    assert res["cache_duration"] == "450s"


@patch("httpx.Client.get")
def test_http_403_access_denied_diagnostics_and_state(mock_get):
    """Verifies HTTP 403 raises GoogleSafeBrowsingAuthError with clear diagnostics and never NO_KNOWN_THREAT_MATCH."""
    mock_resp = MagicMock()
    mock_resp.status_code = 403
    mock_resp.headers = {"content-type": "application/json"}
    mock_resp.content = b'{"error": {"code": 403, "message": "Request not allowed by policy. Verify the Safe Browsing API is enabled.", "status": "PERMISSION_DENIED"}}'
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    with pytest.raises(GoogleSafeBrowsingAuthError) as exc_info:
        provider.search_urls("https://example.com/")

    assert exc_info.value.status_code == 403
    err_str = str(exc_info.value)
    assert "Safe Browsing API is not enabled" in err_str
    assert "API Key Restrictions" in err_str
    assert provider.last_lookup_status == "AUTH_ERROR"
    assert provider.get_status() == "connection_failed"


@patch("httpx.Client.get")
def test_malformed_json_response_handling(mock_get):
    """Verifies malformed JSON with application/json header raises 502."""
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.headers = {"content-type": "application/json"}
    mock_resp.content = b'{"threats": [invalid json'
    mock_get.return_value = mock_resp

    provider = GoogleSafeBrowsingProvider(api_key="mock_key")
    with pytest.raises(GoogleSafeBrowsingError) as exc_info:
        provider.search_urls("https://example.com/", alt="json")

    assert exc_info.value.status_code == 502
    assert "malformed JSON" in str(exc_info.value)


