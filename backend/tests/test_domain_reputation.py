import json
from unittest.mock import patch, MagicMock
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.database.session import SessionLocal
from app.models.entities import DomainReputationRecord, Alert, Investigation
from app.domains.validator import validate_and_normalize_domain
from app.domains.safebrowsing import (
    GoogleSafeBrowsingTimeoutError,
    GoogleSafeBrowsingGatewayTimeoutError,
    GoogleSafeBrowsingConnectionTimeoutError,
    GoogleSafeBrowsingAuthError,
    GoogleSafeBrowsingBadRequestError,
    GoogleSafeBrowsingQuotaError,
    GoogleSafeBrowsingBadGatewayError,
    GoogleSafeBrowsingServiceUnavailableError,
    GoogleSafeBrowsingError,
    inspect_and_decode_response,
)
from app.domains.schemas import (
    STATE_THREAT_MATCH_FOUND,
    STATE_NO_KNOWN_THREAT_MATCH,
    STATE_BAD_REQUEST,
    STATE_INVALID_API_REQUEST,
    STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR,
    STATE_RATE_LIMITED,
    STATE_BAD_GATEWAY,
    STATE_SERVICE_UNAVAILABLE,
    STATE_GATEWAY_TIMEOUT,
    STATE_CONNECTION_TIMEOUT,
    STATE_PROVIDER_UNAVAILABLE,
    STATE_INVALID_URL,
    STATE_CONFIGURATION_ERROR,
)
from app.domains.scamadviser import (
    ScamAdviserProvider,
    ScamAdviserAuthError,
    ScamAdviserQuotaExceededError,
    ScamAdviserProviderError,
)
from app.domains.service import DomainService
from app.investigation.models import (
    InvestigationEvent,
    InvestigationState,
    EvidenceItemModel,
    compute_payload_hash,
)
from app.investigation.agents import (
    EvidenceGatheringCoordinator,
    HypothesisEvaluator,
    ExplanationGenerator,
)


# -----------------------------------------------------------------------------
# 1. Domain Validation & Normalization Tests
# -----------------------------------------------------------------------------

def test_validate_and_normalize_valid_domains():
    assert validate_and_normalize_domain("example.com") == "example.com"
    assert validate_and_normalize_domain("SUB.DOMAIN.EXAMPLE.COM") == "sub.domain.example.com"
    assert validate_and_normalize_domain("https://threat-actor.org/c2/beacon?id=123") == "threat-actor.org"
    assert validate_and_normalize_domain("http://malware.biz:8080/index.php") == "malware.biz"
    assert validate_and_normalize_domain("https://files.suspicious-host.net") == "files.suspicious-host.net"


def test_validate_and_normalize_idn_punycode():
    # IDN German umlaut: münchen.de -> xn--mnchen-3ya.de
    res = validate_and_normalize_domain("münchen.de")
    assert res == "xn--mnchen-3ya.de"


def test_validate_and_normalize_accepts_ip_addresses():
    assert validate_and_normalize_domain("192.0.2.1") == "192.0.2.1"
    assert validate_and_normalize_domain("http://[2001:0db8::1]/") == "2001:db8::1"


def test_validate_and_normalize_rejects_invalid_inputs():
    with pytest.raises(ValueError):
        validate_and_normalize_domain("")

    with pytest.raises(ValueError):
        validate_and_normalize_domain("localhost")

    with pytest.raises(ValueError):
        validate_and_normalize_domain("internal_host")

    with pytest.raises(ValueError):
        validate_and_normalize_domain("https://")

    with pytest.raises(ValueError):
        validate_and_normalize_domain("com")


# -----------------------------------------------------------------------------
# 2. ScamAdviser Provider Adapter Mock Tests
# -----------------------------------------------------------------------------

@patch("httpx.Client.get")
def test_scamadviser_cache_hit(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "domain": "example.com",
        "score": 85,
        "trust_score": 85,
        "risk_level": "low_risk",
        "positive_factors": ["Long domain history", "Valid SSL certificate"],
        "negative_factors": [],
        "whois": {"registrar": "Example Registrar LLC"},
    }
    mock_get.return_value = mock_resp

    provider = ScamAdviserProvider(api_key="test_api_key")
    res = provider.lookup_domain("example.com")

    assert res["trust_score"] == 85
    assert res["risk_level"] == "low_risk"
    assert res["is_cached"] is True
    assert res["freshness_state"] == "cached"
    assert "Valid SSL certificate" in res["positive_factors"]
    assert mock_get.call_count == 1
    assert "/trust/cache" in mock_get.call_args[0][0]


@patch("httpx.Client.get")
def test_scamadviser_cache_miss_triggers_full_scan(mock_get):
    # First call: 404 cache miss; Second call: 200 full scan
    resp_miss = MagicMock()
    resp_miss.status_code = 404

    resp_scan = MagicMock()
    resp_scan.status_code = 200
    resp_scan.json.return_value = {
        "domain": "new-phish-domain.xyz",
        "score": 15,
        "risk_level": "high_risk",
        "positive_factors": [],
        "negative_factors": ["Domain registered 2 days ago", "Reported on phishing blacklists"],
    }
    mock_get.side_effect = [resp_miss, resp_scan]

    provider = ScamAdviserProvider(api_key="test_api_key")
    res = provider.lookup_domain("new-phish-domain.xyz")

    assert res["trust_score"] == 15
    assert res["risk_level"] == "high_risk"
    assert res["is_cached"] is False
    assert res["freshness_state"] == "live_scan"
    assert mock_get.call_count == 2
    assert "/trust/cache" in mock_get.call_args_list[0][0][0]
    assert mock_get.call_args_list[1][0][0].endswith("/trust")


@patch("httpx.Client.get")
def test_scamadviser_stale_cache_503_triggers_full_scan(mock_get):
    # First call: 503 stale cache (>30 days old); Second call: 200 full scan
    resp_stale = MagicMock()
    resp_stale.status_code = 503

    resp_scan = MagicMock()
    resp_scan.status_code = 200
    resp_scan.json.return_value = {
        "domain": "stale-node.net",
        "score": 60,
        "risk_level": "medium_risk",
    }
    mock_get.side_effect = [resp_stale, resp_scan]

    provider = ScamAdviserProvider(api_key="test_api_key")
    res = provider.lookup_domain("stale-node.net")

    assert res["trust_score"] == 60
    assert mock_get.call_count == 2


@patch("httpx.Client.get")
def test_scamadviser_quota_exceeded_raises_error(mock_get):
    resp_429 = MagicMock()
    resp_429.status_code = 429
    resp_429.headers = {"Retry-After": "60"}
    resp_429.text = "Monthly quota exceeded"
    mock_get.return_value = resp_429

    provider = ScamAdviserProvider(api_key="test_api_key")
    with pytest.raises(ScamAdviserQuotaExceededError) as exc_info:
        provider.lookup_domain("quota-test.com")
    assert exc_info.value.retry_after == 60


@patch("httpx.Client.get")
def test_scamadviser_auth_error_raises_error(mock_get):
    resp_401 = MagicMock()
    resp_401.status_code = 401
    resp_401.text = "Invalid API Key"
    mock_get.return_value = resp_401

    provider = ScamAdviserProvider(api_key="invalid_key")
    with pytest.raises(ScamAdviserAuthError):
        provider.lookup_domain("auth-test.com")


# -----------------------------------------------------------------------------
# 3. Telemetry Domain Extraction (Forensic Boundary) Tests
# -----------------------------------------------------------------------------

def test_extract_domain_from_event_with_domain():
    event = InvestigationEvent(
        event_id="EVT-DOM-01",
        src_ip="192.168.1.100",
        dst_ip="203.0.113.5",
        src_port=51234,
        dst_port=443,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={
            "Domain": "https://malicious-telemetry.org/beacon",
            "Flow Bytes/s": 45000.0,
        },
        model_prediction="Command and Control",
        model_confidence=0.88,
    )
    domain = DomainService.extract_domain_from_event(event)
    assert domain == "malicious-telemetry.org"


def test_extract_domain_from_event_with_only_ips_returns_none():
    # CRITICAL FORENSIC RULE: Must NEVER fabricate domain or convert IP to domain
    event = InvestigationEvent(
        event_id="EVT-DOM-02",
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={
            "Flow Duration": 1500.0,
            "Total Fwd Packets": 10,
        },
        model_prediction="PortScan",
        model_confidence=0.85,
    )
    domain = DomainService.extract_domain_from_event(event)
    assert domain is None


def test_create_evidence_item_when_domain_absent():
    db = SessionLocal()
    try:
        service = DomainService()
        event = InvestigationEvent(
            event_id="EVT-DOM-03",
            src_ip="192.168.1.50",
            dst_ip="172.16.0.5",
            src_port=50000,
            dst_port=22,
            protocol="TCP",
            timestamp="2026-11-02T12:00:00Z",
            raw_features={},
            model_prediction="SSH-Patator",
            model_confidence=0.90,
        )
        item = service.create_evidence_item_for_event(event, db)
        assert item.source_type == "external_domain_reputation"
        assert item.observed_fact == "Domain reputation unavailable: no observable domain information was present in the event telemetry."
        assert item.verification_status == "unverified"
        assert item.relation_type == "neutral"
        assert item.content_hash == compute_payload_hash(item.raw_payload)
    finally:
        db.close()


# -----------------------------------------------------------------------------
# 4. Multi-Agent Investigation Integration Tests
# -----------------------------------------------------------------------------

def test_evidence_coordinator_domain_enrichment():
    db = SessionLocal()
    try:
        coordinator = EvidenceGatheringCoordinator()
        event = InvestigationEvent(
            event_id="EVT-DOM-04",
            src_ip="192.168.1.100",
            dst_ip="198.51.100.22",
            src_port=54321,
            dst_port=443,
            protocol="TCP",
            timestamp="2026-11-02T12:00:00Z",
            raw_features={"DNS Query": "c2-beacon.attacker.net"},
            model_prediction="Bot",
            model_confidence=0.91,
            observed_domain="c2-beacon.attacker.net",
        )

        items, _ = coordinator.execute_plan(
            event=event,
            plan_steps=[],
            existing_ledger=[],
            db_session=db,
        )

        # Coordinator automatically performs domain reputation enrichment
        domain_items = [i for i in items if i.source_type == "external_domain_reputation"]
        assert len(domain_items) == 1
        assert "c2-beacon.attacker.net" in domain_items[0].observed_fact or "Safe Browsing" in domain_items[0].observed_fact or "ScamAdviser" in domain_items[0].observed_fact
        assert domain_items[0].evidence_uid.startswith("EVD-")
    finally:
        db.close()


def test_explanation_generator_includes_domain_intelligence():
    generator = ExplanationGenerator()
    ev = InvestigationEvent(
        event_id="EVT-DOM-05",
        src_ip="192.168.1.105",
        dst_ip="203.0.113.10",
        src_port=49999,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={},
        model_prediction="DDoS",
        model_confidence=0.89,
        observed_domain="phishing-site.com",
    )

    dom_payload = {
        "domain": "phishing-site.com",
        "provider": "ScamAdviser",
        "trust_score": 12,
        "risk_level": "high_risk",
        "positive_factors": [],
        "negative_factors": ["Blacklisted by 4 engines"],
    }
    state = InvestigationState(
        event=ev,
        investigation_id="INV-TEST-DOM-01",
        evidence_ledger=[
            EvidenceItemModel(
                evidence_uid="EVD-001",
                event_id=ev.event_id,
                source_type="external_domain_reputation",
                observed_fact="Domain reputation trust score = 12/100 (High Risk)",
                timestamp="2026-11-02T12:00:00Z",
                relation_type="supporting",
                provenance="ScamAdviser Cloud API v2",
                verification_status="verified",
                raw_payload=dom_payload,
                content_hash=compute_payload_hash(dom_payload),
            )
        ],
    )

    report = generator.generate_report(state)
    assert "external_domain_intelligence" in report
    intel = report["external_domain_intelligence"]
    assert intel["domain"] == "phishing-site.com"
    assert intel["trust_score"] == 12
    assert intel["risk_level"] == "high_risk"
    assert "forensic_disclaimer" in intel


# -----------------------------------------------------------------------------
# 5. FastAPI Endpoints Tests
# -----------------------------------------------------------------------------

def test_api_domain_status():
    client = TestClient(app)
    response = client.get("/api/v1/domains/status")
    assert response.status_code == 200
    data = response.json()
    assert data["provider_name"] == "google_safe_browsing_v5"
    assert "status" in data
    assert "masked_api_key" in data
    assert "base_url" in data
    # Security check: never exposes unmasked full private key in status API
    if data["status"] in ("configured", "connection_successful", "connection_failed"):
        assert "..." in data["masked_api_key"] or data["masked_api_key"] == "********"


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_api_domain_lookup_accepts_ip_url(mock_search):
    mock_search.return_value = {"threats": [], "threat_types": [], "cache_duration": "300s", "raw_response": {}}
    client = TestClient(app)
    response = client.post("/api/v1/domains/lookup", json={"domain": "192.0.2.1", "request_id": "ui-request-01"})
    assert response.status_code == 200
    assert response.json()["url"] == "https://192.0.2.1/"
    assert response.json()["result_state"] in ("NO_KNOWN_THREAT_MATCH", "NO_MATCH_FOUND")
    assert response.json()["lookup_id"] == "ui-request-01"


def test_api_domain_history():
    client = TestClient(app)
    response = client.get("/api/v1/domains/history?limit=10")
    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert "total_count" in data
    assert isinstance(data["items"], list)


# -----------------------------------------------------------------------------
# 6. Section F: Deterministic Comprehensive Domain Intelligence Tests
# -----------------------------------------------------------------------------

@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_normal_domain_lookup(mock_search):
    """Test 1: Normal domain lookup -> NO_KNOWN_THREAT_MATCH, 200 OK, valid digests."""
    mock_search.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {"threats": [], "cacheDuration": "300s"},
        "http_status": 200,
    }
    client = TestClient(app)
    response = client.post("/api/v1/domains/lookup", json={"url": "example.com", "request_id": "test-req-normal"})
    assert response.status_code == 200
    data = response.json()
    assert data["result_state"] == STATE_NO_KNOWN_THREAT_MATCH
    assert data["is_threat"] is False
    assert data["threat_types"] == []
    assert data["audit_record_digest"] is not None
    assert data["provider_raw_digest"] is not None
    assert data["verification_status"] == "VERIFIED (TAMPER-FREE)"
    assert data["lookup_id"] == "test-req-normal"


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_url_with_path_and_query(mock_search):
    """Test 2: URL containing path and query parameters -> normalized correctly."""
    mock_search.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {},
        "http_status": 200,
    }
    client = TestClient(app)
    target_url = "https://path-query-test.org/checkout/payment?session=xyz123&ref=banner"
    response = client.post(
        "/api/v1/domains/lookup",
        json={"url": target_url, "bypass_cache": True, "request_id": "test-req-path-query"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["url"] == target_url
    assert data["normalized_domain"] == "path-query-test.org"
    assert data["result_state"] == STATE_NO_KNOWN_THREAT_MATCH
    assert mock_search.called
    called_url = mock_search.call_args[0][0]
    assert called_url == target_url


def test_invalid_url_input():
    """Test 3: Invalid URL input -> returns INVALID_URL result state without throwing unhandled exceptions."""
    client = TestClient(app)
    response = client.post("/api/v1/domains/lookup", json={"url": "ftp://bad-scheme.org", "request_id": "test-req-invalid"})
    assert response.status_code == 200
    data = response.json()
    assert data["result_state"] == STATE_INVALID_URL
    assert data["is_threat"] is False
    assert "Invalid URL" in data["message"] or "Scheme" in data["message"]


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_provider_timeout_handling_never_returns_cached_safe(mock_search):
    """Test 4: Provider timeout -> returns PROVIDER_UNAVAILABLE; never masks timeout with old cached clean record."""
    # First, mock a clean record so it enters the database
    mock_search.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {},
        "http_status": 200,
    }
    client = TestClient(app)
    res1 = client.post("/api/v1/domains/lookup", json={"url": "https://timeout-test-domain.com", "bypass_cache": True})
    assert res1.status_code == 200
    assert res1.json()["result_state"] == STATE_NO_KNOWN_THREAT_MATCH

    # Now simulate a subsequent live lookup that times out
    mock_search.side_effect = GoogleSafeBrowsingTimeoutError("Safe Browsing API request timed out after 5.0 seconds")
    res2 = client.post("/api/v1/domains/lookup", json={"url": "https://timeout-test-domain.com", "bypass_cache": True})
    assert res2.status_code == 200
    data = res2.json()
    # CRITICAL: A timeout must NEVER silently return NO_KNOWN_THREAT_MATCH
    assert data["result_state"] in (STATE_GATEWAY_TIMEOUT, STATE_PROVIDER_UNAVAILABLE)
    assert data["is_threat"] is False
    assert "timed out" in data["message"].lower() or "timeout" in data["message"].lower() or "unavailable" in data["message"].lower()
    assert data["http_status"] == 504


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_unsuccessful_api_response_auth_error(mock_search):
    """Test 5: Unsuccessful API response (401/403 or quota) -> returns AUTHENTICATION_OR_AUTHORIZATION_ERROR / CONFIGURATION_ERROR."""
    mock_search.side_effect = GoogleSafeBrowsingAuthError("Google Safe Browsing API returned 403 Forbidden")
    client = TestClient(app)
    response = client.post("/api/v1/domains/lookup", json={"url": "https://auth-error-test.com", "bypass_cache": True})
    assert response.status_code == 200
    data = response.json()
    assert data["result_state"] in (STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR, STATE_CONFIGURATION_ERROR)
    assert data["is_threat"] is False
    assert "403" in data["message"] or "forbidden" in data["message"].lower() or "denied" in data["message"].lower()


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_confirmed_threat_fixture(mock_search):
    """Test 6: Confirmed threat fixture -> THREAT_MATCH_FOUND, is_threat=True, threat_types populated."""
    mock_search.return_value = {
        "threats": [
            {
                "url": "http://malware.testing.google.test/testing/malware/",
                "threatTypes": ["MALWARE"],
            }
        ],
        "threat_types": ["MALWARE"],
        "cache_duration": "300s",
        "raw_response": {
            "threats": [{"url": "http://malware.testing.google.test/testing/malware/", "threatTypes": ["MALWARE"]}]
        },
        "http_status": 200,
    }
    client = TestClient(app)
    response = client.post(
        "/api/v1/domains/lookup",
        json={"url": "http://malware.testing.google.test/testing/malware/", "request_id": "test-req-threat"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["result_state"] == STATE_THREAT_MATCH_FOUND
    assert data["is_threat"] is True
    assert "MALWARE" in data["threat_types"]
    assert "malware" in data["matched_urls"][0].lower()


def test_provider_status_connectivity_separation():
    """Test 7: Decoupled provider credentials vs connectivity status."""
    client = TestClient(app)
    response = client.get("/api/v1/domains/status")
    assert response.status_code == 200
    data = response.json()
    assert "credentials_configured" in data
    assert "connectivity_tested" in data
    assert "last_request_status" in data
    assert isinstance(data["credentials_configured"], bool)


# -----------------------------------------------------------------------------
# 7. Section 6: Specific Deterministic Tests for Accurate Classifications
# -----------------------------------------------------------------------------

@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_valid_http_200_with_threat(mock_search):
    """Deterministic: HTTP 200 with threat matches -> THREAT_MATCH_FOUND."""
    mock_search.return_value = {
        "threats": [{"url": "https://malware.evil.com/payload.exe", "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"]}],
        "threat_types": ["MALWARE", "SOCIAL_ENGINEERING"],
        "cache_duration": "300s",
        "raw_response": {},
        "http_status": 200,
    }
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://malware.evil.com/payload.exe", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_THREAT_MATCH_FOUND
    assert data["is_threat"] is True
    assert "MALWARE" in data["threat_types"]
    assert data["http_status"] == 200


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_valid_http_200_without_threats(mock_search):
    """Deterministic: HTTP 200 with empty threats -> NO_KNOWN_THREAT_MATCH."""
    mock_search.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {},
        "http_status": 200,
    }
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://completely-clean-site.org", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_NO_KNOWN_THREAT_MATCH
    assert data["is_threat"] is False
    assert data["threat_types"] == []
    assert data["http_status"] == 200


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_http_400_json_error(mock_search):
    """Deterministic: HTTP 400 with JSON error -> BAD_REQUEST / INVALID_API_REQUEST (never Gateway Timeout)."""
    mock_search.side_effect = GoogleSafeBrowsingBadRequestError(
        "Google Safe Browsing bad request (HTTP 400): INVALID_ARGUMENT: Field 'urls' must not be empty.",
        status_code=400,
    )
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://bad-request-test.com", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] in (STATE_BAD_REQUEST, STATE_INVALID_API_REQUEST)
    assert data["is_threat"] is False
    assert data["http_status"] == 400
    # Must NOT label HTTP 400 as Gateway Timeout
    assert "gateway timeout" not in data["message"].lower()


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_http_400_non_utf8_body(mock_search):
    """Deterministic: HTTP 400 with non-UTF-8 body -> decodes safely and maps to BAD_REQUEST."""
    mock_search.side_effect = GoogleSafeBrowsingBadRequestError(
        "Google Safe Browsing bad request (HTTP 400): HTTP 400 (binary body with invalid UTF-8 bytes \ufffd\ufffd)",
        status_code=400,
    )
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://non-utf8-400-test.com", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] in (STATE_BAD_REQUEST, STATE_INVALID_API_REQUEST)
    assert data["http_status"] == 400
    assert "gateway timeout" not in data["message"].lower()


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_http_403(mock_search):
    """Deterministic: HTTP 403 -> AUTHENTICATION_OR_AUTHORIZATION_ERROR."""
    mock_search.side_effect = GoogleSafeBrowsingAuthError(
        "Google Safe Browsing access denied (HTTP 403): The Safe Browsing API is not enabled in this project.",
        status_code=403,
    )
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://http403-test.com", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR
    assert data["http_status"] == 403


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_http_429(mock_search):
    """Deterministic: HTTP 429 -> RATE_LIMITED."""
    mock_search.side_effect = GoogleSafeBrowsingQuotaError(
        "Google Safe Browsing API rate limit or quota exceeded (HTTP 429).",
        status_code=429,
    )
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://rate-limit-test.com", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_RATE_LIMITED
    assert data["http_status"] == 429


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_http_504(mock_search):
    """Deterministic: HTTP 504 -> GATEWAY_TIMEOUT."""
    mock_search.side_effect = GoogleSafeBrowsingGatewayTimeoutError(
        "Google Safe Browsing gateway timeout (HTTP 504).",
        status_code=504,
    )
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://gateway-timeout-test.com", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_GATEWAY_TIMEOUT
    assert data["http_status"] == 504


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_connection_timeout(mock_search):
    """Deterministic: Connection timeout -> CONNECTION_TIMEOUT."""
    mock_search.side_effect = GoogleSafeBrowsingConnectionTimeoutError(
        "Connection to Google Safe Browsing timed out",
        status_code=504,
    )
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "https://connection-timeout-test.com", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_CONNECTION_TIMEOUT
    assert data["http_status"] == 504


def test_deterministic_invalid_url():
    """Deterministic: Malformed input -> INVALID_URL."""
    client = TestClient(app)
    res = client.post("/api/v1/domains/lookup", json={"url": "javascript:alert(document.cookie)", "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["result_state"] == STATE_INVALID_URL
    assert data["is_threat"] is False


@patch("app.api.v1.endpoints.domains.domain_service.provider.search_urls")
def test_deterministic_url_with_path_and_query(mock_search):
    """Deterministic: URL with path and query parameters preserves full target."""
    mock_search.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {},
        "http_status": 200,
    }
    client = TestClient(app)
    test_target = "https://forensics-test-bank.com/portal/auth?action=verify&session=987654"
    res = client.post("/api/v1/domains/lookup", json={"url": test_target, "bypass_cache": True})
    assert res.status_code == 200
    data = res.json()
    assert data["url"] == test_target
    assert data["normalized_domain"] == "forensics-test-bank.com"
    assert data["result_state"] == STATE_NO_KNOWN_THREAT_MATCH
    assert mock_search.called
    called_url = mock_search.call_args[0][0]
    assert called_url == test_target

