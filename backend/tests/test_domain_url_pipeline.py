import json
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock

import pytest
import httpx
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.domains.safebrowsing import GoogleSafeBrowsingError, GoogleSafeBrowsingProvider
from app.domains.validator import normalize_url, validate_and_normalize_domain
from app.database.base import Base
from app.domains.service import DomainService
from app.investigation.models import compute_payload_hash
from app.models import entities  # register all metadata tables for FK resolution


@pytest.mark.parametrize(("source", "expected"), [
    ("example.com", "https://example.com/"),
    ("sub.example.com", "https://sub.example.com/"),
    ("example.org/path", "https://example.org/path"),
    ("example.net/search?q=test", "https://example.net/search?q=test"),
    ("example.test", "https://example.test/"),
    ("unseen-research-host.example.org", "https://unseen-research-host.example.org/"),
    ("subdomain.example.com", "https://subdomain.example.com/"),
    ("https://a.b.example.com/a/b/c?x=1&y=two#fragment", "https://a.b.example.com/a/b/c?x=1&y=two"),
    ("http://example.com/path?query=value", "http://example.com/path?query=value"),
    ("HTTPS://EXAMPLE.COM.:443/a/../login", "https://example.com:443/login"),
    ("münchen.de", "https://xn--mnchen-3ya.de/"),
    ("münchen.de/path?q=1#ref", "https://xn--mnchen-3ya.de/path?q=1"),
    ("http://192.0.2.1/", "http://192.0.2.1/"),
    ("192.0.2.1", "https://192.0.2.1/"),
    ("[2001:db8::1]", "https://[2001:db8::1]/"),
    ("2001:db8::1", "https://[2001:db8::1]/"),
    ("https://[2001:0db8::1]:8443/a", "https://[2001:db8::1]:8443/a"),
    ("example.com:8080/path", "https://example.com:8080/path"),
    ("http://192.0.2.1:8080/api", "http://192.0.2.1:8080/api"),
])
def test_url_normalization_is_generic_and_preserves_lookup_target(source, expected):
    assert normalize_url(source) == expected


@pytest.mark.parametrize("source", [
    "", "https://", "file:///etc/passwd", "javascript:alert(1)",
    "ftp://example.com/", "https://bad_host.example/", "https://example.com:99999/",
    "https://-bad.example/", "https://user:pass@example.com/",
])
def test_invalid_or_unsupported_urls_are_rejected(source):
    with pytest.raises(ValueError):
        normalize_url(source)


def test_hostname_helper_returns_idna_host_and_ip():
    assert validate_and_normalize_domain("https://MÜNCHEN.de/login") == "xn--mnchen-3ya.de"
    assert validate_and_normalize_domain("http://[2001:db8::1]/") == "2001:db8::1"


def test_v5_uses_encoded_documented_urls_parameter():
    response = MagicMock()
    response.status_code = 200
    response.content = b'{"threats":[],"cacheDuration":"12.5s"}'
    client = MagicMock()
    client.get.return_value = response
    provider = GoogleSafeBrowsingProvider(api_key="test-key")
    result = provider.search_urls("https://example.com/a b?next=/login", client=client)
    args, kwargs = client.get.call_args
    assert args[0] == "https://safebrowsing.googleapis.com/v5/urls:search"
    assert ("urls", "https://example.com/a%20b?next=/login") in kwargs["params"]
    assert ("alt", "json") not in kwargs["params"]
    assert ("key", "test-key") in kwargs["params"]
    assert "application/x-protobuf" in kwargs["headers"]["Accept"]
    assert kwargs["headers"]["x-goog-api-key"] == "test-key"
    assert result["checked_urls"] == ["https://example.com/a%20b?next=/login"]
    assert result["is_safe"] is None
    assert result["result_state"] == "NO_MATCH_FOUND"
    assert result["cache_duration"] == "12.5s"


def test_invalid_utf8_success_body_is_provider_parse_error_not_url_error():
    response = MagicMock()
    response.status_code = 200
    response.content = b'{"x":\xac}'
    client = MagicMock()
    client.get.return_value = response
    provider = GoogleSafeBrowsingProvider(api_key="test-key")
    with pytest.raises(GoogleSafeBrowsingError, match="malformed JSON"):
        provider.search_urls("example.com", client=client)


def test_malformed_threat_payload_is_provider_parse_error():
    response = MagicMock()
    response.status_code = 200
    response.content = b'{"threats":{"unexpected":true}}'
    client = MagicMock()
    client.get.return_value = response
    provider = GoogleSafeBrowsingProvider(api_key="test-key")
    with pytest.raises(GoogleSafeBrowsingError, match="malformed threat"):
        provider.search_urls("example.com", client=client)


def test_invalid_utf8_error_body_does_not_mask_http_status():
    response = MagicMock()
    response.status_code = 403
    response.content = b"\xac\xac\xac"
    response.text = ""
    client = MagicMock()
    client.get.return_value = response
    provider = GoogleSafeBrowsingProvider(api_key="test-key")
    with pytest.raises(Exception, match="HTTP 403"):
        provider.search_urls("example.com", client=client)


def test_v5_enforces_documented_url_batch_limit():
    provider = GoogleSafeBrowsingProvider(api_key="test-key")
    with pytest.raises(GoogleSafeBrowsingError, match="max 50"):
        provider.search_urls([f"https://host{i}.example.org/" for i in range(51)])


def test_concurrent_provider_lookups_keep_exact_targets_associated():
    provider = GoogleSafeBrowsingProvider(api_key="test-key")
    client = MagicMock()

    def respond(_endpoint, params, **_kwargs):
        url = dict(params)["urls"]
        return httpx.Response(200, json={"threats": [], "cacheDuration": "30s"})

    client.get.side_effect = respond
    targets = ["alpha.example.org/a", "beta.example.net/b", "gamma.example.com/c"]
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(lambda target: provider.check_url(target, client=client), targets))
    assert [result["checked_urls"][0] for result in results] == [
        normalize_url(target) for target in targets
    ]


def test_cache_is_exact_url_scoped_and_lookup_ids_are_distinct():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    provider = MagicMock()
    provider.api_key = "test-key"
    provider.search_urls.return_value = {
        "threats": [], "threat_types": [], "cache_duration": "600s",
        "raw_response": {"threats": [], "cacheDuration": "600s"},
    }
    service = DomainService(provider=provider)
    try:
        first = service.lookup_domain("https://unseen.example.org/login", db, request_id="request-a")
        other_page = service.lookup_domain("https://unseen.example.org/payment", db, request_id="request-b")
        cached_first = service.lookup_domain("https://unseen.example.org/login", db, request_id="request-c")
        assert first.url == "https://unseen.example.org/login"
        assert other_page.url == "https://unseen.example.org/payment"
        assert cached_first.url == first.url
        assert cached_first.is_cached is True
        assert provider.search_urls.call_count == 2
        assert json.loads(first.raw_response_json)["lookup_id"] == "request-a"
        assert json.loads(other_page.raw_response_json)["lookup_id"] == "request-b"
        assert first.content_hash == compute_payload_hash(json.loads(first.raw_response_json))
        first.raw_response_json = "{truncated-cache"
        db.commit()
        repaired = service.lookup_domain("https://unseen.example.org/login", db, request_id="request-d")
        assert provider.search_urls.call_count == 3
        assert repaired.is_cached is False
        assert json.loads(repaired.raw_response_json)["lookup_id"] == "request-d"
    finally:
        db.close()
        Base.metadata.drop_all(engine)
        engine.dispose()
