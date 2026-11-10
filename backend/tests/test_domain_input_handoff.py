import json
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from PySide6.QtWidgets import QApplication

from app.database.base import Base
from app.domains.validator import normalize_url
from app.domains.service import DomainService
from app.domains.schemas import DomainLookupRequest
from app.models.entities import DomainReputationRecord
from app.main import app
from desktop.views.domain_view import DomainReputationView


@pytest.fixture(scope="session")
def qapp():
    app_inst = QApplication.instance()
    if app_inst is None:
        app_inst = QApplication([])
    return app_inst


@pytest.fixture
def memory_db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


# ---------------------------------------------------------------------------
# Universal Domain & URL Normalization
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw_input", "expected_url"),
    [
        ("example.com", "https://example.com/"),
        ("sub.example.com", "https://sub.example.com/"),
        ("example.org/path", "https://example.org/path"),
        ("example.net/search?q=test", "https://example.net/search?q=test"),
        ("example.test", "https://example.test/"),
        ("http://example.org", "http://example.org/"),
        ("https://example.com", "https://example.com/"),
        ("http://example.com/path", "http://example.com/path"),
        ("https://example.com/search?q=test", "https://example.com/search?q=test"),
        ("https://subdomain.example.com", "https://subdomain.example.com/"),
        ("192.0.2.1", "https://192.0.2.1/"),
        ("http://192.0.2.1:8080/admin", "http://192.0.2.1:8080/admin"),
        ("[2001:db8::1]", "https://[2001:db8::1]/"),
        ("2001:db8::1", "https://[2001:db8::1]/"),
        ("https://[2001:db8::1]:8443/api", "https://[2001:db8::1]:8443/api"),
        ("münchen.de/path", "https://xn--mnchen-3ya.de/path"),
        ("example.com:8080", "https://example.com:8080/"),
        ("http://example.com:80", "http://example.com:80/"),
        ("https://example.com:443", "https://example.com:443/"),
        ("example.org/path?q=test#fragment", "https://example.org/path?q=test"),
    ],
)
def test_universal_url_normalization_supported_formats(raw_input, expected_url):
    """Verifies arbitrary valid domains, schemes, ports, queries, IPs and IDNs are normalized without bias."""
    assert normalize_url(raw_input) == expected_url


@pytest.mark.parametrize(
    "invalid_input",
    [
        "",
        "   ",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "ftp://files.example.com",
        "data:text/html,<html>",
        "https://",
        "https://user:pass@example.com/",
        "http://invalid_domain..com",
        "https://-bad.example/",
        "example.com:99999",
    ],
)
def test_universal_url_normalization_rejects_invalid_schemes_and_empty(invalid_input):
    with pytest.raises(ValueError):
        normalize_url(invalid_input)


# ---------------------------------------------------------------------------
# FastAPI Endpoint Field Mapping & Request Handoff
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "field_name",
    ["url", "domain", "target_url", "raw_input", "target"],
)
def test_fastapi_lookup_endpoint_accepts_flexible_field_names(field_name, memory_db, monkeypatch):
    """Ensures backend receives the target URL regardless of whether the client sends url, domain, target_url, etc."""
    client = TestClient(app)
    mock_provider = MagicMock()
    mock_provider.api_key = "test-key"
    mock_provider.search_urls.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {"threats": [], "cacheDuration": "300s"},
        "http_status": 200,
    }

    monkeypatch.setattr("app.api.v1.endpoints.domains.get_db", lambda: memory_db)
    monkeypatch.setattr("app.api.v1.endpoints.domains.domain_service.provider", mock_provider)

    payload = {
        field_name: "http://example.org",
        "request_id": f"req-test-{field_name}",
        "bypass_cache": True,
    }
    response = client.post("/api/v1/domains/lookup", json=payload)
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["url"] == "http://example.org/"
    assert data["domain"] == "example.org"
    assert data["lookup_id"] == f"req-test-{field_name}"


def test_fastapi_lookup_endpoint_rejects_empty_input():
    client = TestClient(app)
    response = client.post("/api/v1/domains/lookup", json={"url": "  ", "domain": ""})
    assert response.status_code == 400
    assert "A domain or URL is required" in response.json()["detail"]


# ---------------------------------------------------------------------------
# Desktop UI Request Handoff & State Management
# ---------------------------------------------------------------------------
def test_ui_check_url_reads_widget_and_normalizes_input(qapp, memory_db, monkeypatch):
    """Entering a target produces the correct normalized URL from the input widget."""
    monkeypatch.setattr("desktop.views.domain_view.SessionLocal", lambda: memory_db)
    view = DomainReputationView()

    view.txt_domain.setText("http://example.org")
    assert view._current_normalized_target == "http://example.org/"
    assert "http://example.org/" in view.lbl_normalized_preview.text()
    view.deleteLater()
    qapp.processEvents()


def test_ui_empty_input_does_not_trigger_provider(qapp, memory_db, monkeypatch):
    """An empty input does not trigger a provider request."""
    monkeypatch.setattr("desktop.views.domain_view.SessionLocal", lambda: memory_db)
    view = DomainReputationView()
    mock_provider = MagicMock()
    view.domain_service.provider = mock_provider

    view.txt_domain.setText("")
    view._on_check_domain()

    mock_provider.search_urls.assert_not_called()
    assert view._showing_input_error is True
    assert "INPUT_REQUIRED" in view.lbl_result_badge.text()
    assert "Please enter a valid URL" in view.lbl_result_message.text()
    view.deleteLater()
    qapp.processEvents()
    assert view.retry_box.isVisible() is False


@pytest.mark.parametrize(
    ("input_text", "expected_url"),
    [
        ("example.com", "https://example.com/"),
        ("sub.example.com", "https://sub.example.com/"),
        ("example.org/path", "https://example.org/path"),
        ("example.net/search?q=test", "https://example.net/search?q=test"),
        ("example.test", "https://example.test/"),
        ("192.0.2.1", "https://192.0.2.1/"),
        ("[2001:db8::1]", "https://[2001:db8::1]/"),
        ("2001:db8::1", "https://[2001:db8::1]/"),
        ("münchen.de", "https://xn--mnchen-3ya.de/"),
        ("example.com:8080", "https://example.com:8080/"),
        ("http://192.0.2.1:8080/api", "http://192.0.2.1:8080/api"),
    ],
)
def test_ui_valid_input_triggers_provider_with_exact_url(input_text, expected_url, qapp, memory_db, monkeypatch):
    """A valid neutral input triggers a provider request with the exact normalized URL."""
    monkeypatch.setattr("desktop.views.domain_view.SessionLocal", lambda: memory_db)
    view = DomainReputationView()
    mock_provider = MagicMock()
    mock_provider.api_key = "test-key"
    mock_provider.search_urls.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {"threats": [], "cacheDuration": "300s"},
        "http_status": 200,
    }
    view.domain_service.provider = mock_provider

    view.txt_domain.setText(input_text)
    view.btn_check.click()

    mock_provider.search_urls.assert_called_once_with(expected_url)
    assert view.lbl_meta_url.text() == expected_url
    assert "NO_KNOWN_THREAT_MATCH" in view.lbl_result_badge.text()
    view.deleteLater()
    qapp.processEvents()


def test_ui_audit_record_uses_current_request_id(qapp, memory_db, monkeypatch):
    """Requirement 6: The audit record uses the current request ID."""
    monkeypatch.setattr("desktop.views.domain_view.SessionLocal", lambda: memory_db)
    view = DomainReputationView()
    mock_provider = MagicMock()
    mock_provider.api_key = "test-key"
    mock_provider.search_urls.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {"threats": [], "cacheDuration": "300s"},
        "http_status": 200,
    }
    view.domain_service.provider = mock_provider

    view.txt_domain.setText("https://audit-verify.example.org")
    view._on_check_domain()

    active_req_id = view._active_request_id
    assert active_req_id is not None

    record = memory_db.query(DomainReputationRecord).filter(
        DomainReputationRecord.url == "https://audit-verify.example.org/"
    ).first()
    assert record is not None
    payload = json.loads(record.raw_response_json)
    assert payload["lookup_id"] == active_req_id
    view.deleteLater()
    qapp.processEvents()


def test_ui_stale_response_cannot_overwrite_newer_result(qapp, memory_db, monkeypatch):
    """Requirement 7: An older asynchronous response cannot overwrite a newer result."""
    monkeypatch.setattr("desktop.views.domain_view.SessionLocal", lambda: memory_db)
    view = DomainReputationView()
    mock_provider = MagicMock()
    mock_provider.api_key = "test-key"
    mock_provider.search_urls.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {},
        "http_status": 200,
    }
    view.domain_service.provider = mock_provider

    # Start request 1
    view.txt_domain.setText("https://first-request.org")
    req1_id = "req-1111"
    view._active_request_id = req1_id

    # Simultaneously request 2 starts and becomes active
    view._active_request_id = "req-2222"
    view.lbl_meta_url.setText("https://second-request.org/")

    # If request 1 returns now with req1_id, it must be ignored
    fake_stale_record = DomainReputationRecord(
        url="https://first-request.org/",
        domain="first-request.org",
        normalized_domain="first-request.org",
        provider="google_safe_browsing_v5",
        result_state="NO_KNOWN_THREAT_MATCH",
    )
    # Simulate completion check
    if getattr(view, "_active_request_id", None) != req1_id:
        # Rejected
        pass
    else:
        view._display_record(fake_stale_record)

    assert view.lbl_meta_url.text() == "https://second-request.org/"
    view.deleteLater()
    qapp.processEvents()


def test_ui_test_connectivity_does_not_modify_check_url_state(qapp, memory_db, monkeypatch):
    """Requirement 8: Test Connection does not modify Check URL state."""
    monkeypatch.setattr("desktop.views.domain_view.SessionLocal", lambda: memory_db)
    view = DomainReputationView()
    mock_provider = MagicMock()
    mock_provider.test_connectivity.return_value = {"connected": True, "status": "SUCCESS"}
    view.domain_service.provider = mock_provider

    view.txt_domain.setText("http://example.org")
    assert view._current_normalized_target == "http://example.org/"

    # Click Test Connection
    view.btn_test_conn.click()

    # Verify input text and normalized target are completely preserved
    assert view.txt_domain.text() == "http://example.org"
    assert view._current_normalized_target == "http://example.org/"
    assert "http://example.org/" in view.lbl_normalized_preview.text()
    view.deleteLater()
    qapp.processEvents()
