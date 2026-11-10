"""Comprehensive Test Suite for EVIDENCEOS Universal Website Impersonation & Risk Intelligence.

Tests:
1. Module 1: Live Reputation Lookup (LIVE_QUERY vs CACHED, request IDs, failure handling, controlled Google test URLs).
2. Module 2: Domain Intelligence (RDAP, DNS, TLS metadata, redirect chains, unavailable data neutral handling).
3. Module 3: Impersonation Detection (Levenshtein/Damerau, homoglyphs, mixed script, IDN, subdomain stuffing, brand lists).
4. Module 4: Safe Content Analysis (SSRF protections, size/timeout limits, binary blocking, credential forms).
5. Module 5: Final Risk Assessment (KNOWN_THREAT, SUSPICIOUS_INDICATORS, NO_KNOWN_THREAT_MATCH, INCONCLUSIVE, SHA-256 integrity).
"""
import json
import pytest
from unittest.mock import MagicMock, patch

from app.domains.reputation import (
    GoogleSafeBrowsingReputationAdapter,
    ReputationResult,
)
from app.domains.intelligence import (
    DomainIntelligenceEngine,
    RDAPInfo,
    DNSInfo,
    TLSInfo,
    RedirectInfo,
    is_safe_public_ip,
)
from app.domains.impersonation import (
    ImpersonationDetector,
    damerau_levenshtein_distance,
    string_similarity_ratio,
    normalize_homoglyphs,
    has_mixed_scripts,
)
from app.domains.content_analyzer import (
    SafeContentAnalyzer,
    ContentAnalysisReport,
)
from app.domains.risk_assessment import (
    RiskAssessmentEngine,
    OUTCOME_KNOWN_THREAT,
    OUTCOME_SUSPICIOUS_INDICATORS,
    OUTCOME_NO_KNOWN_THREAT_MATCH,
    OUTCOME_INCONCLUSIVE,
)
from app.domains.service import DomainService
from app.domains.safebrowsing import (
    GoogleSafeBrowsingProvider,
    TEST_URL_MALWARE,
    TEST_URL_PHISHING,
    TEST_URL_UNWANTED,
)


# =============================================================================
# MODULE 1: LIVE REPUTATION LOOKUP & PROVIDER ADAPTER
# =============================================================================

def test_reputation_adapter_distinguishes_live_query_and_request_id():
    """Module 1: ReputationResult tracks request_id, timestamps, and query_type."""
    mock_sb = MagicMock()
    mock_sb.api_key = "test-key"
    mock_sb.search_urls.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {"threats": [], "cacheDuration": "300s"},
        "http_status": 200,
    }
    adapter = GoogleSafeBrowsingReputationAdapter(mock_sb)
    req_id = "req-test-12345"
    result = adapter.check_url("https://example.com/", request_id=req_id)

    assert result.request_id == req_id
    assert result.query_type == "LIVE_QUERY"
    assert result.cache_status == "MISS"
    assert result.status == "NO_THREAT_MATCH"
    assert result.is_threat is False
    assert result.retrieved_at is not None
    assert result.http_status == 200


def test_reputation_adapter_controlled_google_test_urls():
    """Module 1: Verifies official Google Safe Browsing test URLs identify threats correctly."""
    mock_sb = MagicMock()
    mock_sb.api_key = "test-key"

    # 1. Malware test URL
    mock_sb.search_urls.return_value = {
        "threats": [{"url": TEST_URL_MALWARE, "threatType": "MALWARE"}],
        "threat_types": ["MALWARE"],
        "cache_duration": "300s",
        "raw_response": {"threats": [{"threatType": "MALWARE"}]},
        "http_status": 200,
    }
    adapter = GoogleSafeBrowsingReputationAdapter(mock_sb)
    res_mal = adapter.check_url(TEST_URL_MALWARE)
    assert res_mal.status == "THREAT_MATCH"
    assert res_mal.is_threat is True
    assert "MALWARE" in res_mal.threat_types

    # 2. Phishing test URL
    mock_sb.search_urls.return_value = {
        "threats": [{"url": TEST_URL_PHISHING, "threatType": "SOCIAL_ENGINEERING"}],
        "threat_types": ["SOCIAL_ENGINEERING"],
        "cache_duration": "300s",
        "raw_response": {"threats": [{"threatType": "SOCIAL_ENGINEERING"}]},
        "http_status": 200,
    }
    res_phish = adapter.check_url(TEST_URL_PHISHING)
    assert res_phish.status == "THREAT_MATCH"
    assert res_phish.is_threat is True
    assert "SOCIAL_ENGINEERING" in res_phish.threat_types


def test_reputation_adapter_never_treats_failure_as_clean():
    """Module 1: Network timeouts, 403, and 500 errors must NEVER result in NO_THREAT_MATCH."""
    from app.domains.safebrowsing import (
        GoogleSafeBrowsingAuthError,
        GoogleSafeBrowsingTimeoutError,
        GoogleSafeBrowsingError,
    )
    mock_sb = MagicMock()
    mock_sb.api_key = "test-key"

    adapter = GoogleSafeBrowsingReputationAdapter(mock_sb)

    # 1. Auth error (HTTP 403)
    mock_sb.search_urls.side_effect = GoogleSafeBrowsingAuthError("Forbidden", status_code=403)
    res_auth = adapter.check_url("https://example.com/")
    assert res_auth.status == "ERROR"
    assert res_auth.is_threat is False
    assert res_auth.http_status == 403
    assert "Access Denied" in res_auth.error_message

    # 2. Timeout error (HTTP 504)
    mock_sb.search_urls.side_effect = GoogleSafeBrowsingTimeoutError("Timed out")
    res_timeout = adapter.check_url("https://example.com/")
    assert res_timeout.status == "TIMEOUT"
    assert res_timeout.http_status == 504
    assert res_timeout.is_threat is False

    # 3. Provider error (HTTP 502)
    mock_sb.search_urls.side_effect = GoogleSafeBrowsingError("Bad Gateway", status_code=502)
    res_err = adapter.check_url("https://example.com/")
    assert res_err.status == "ERROR"
    assert res_err.http_status == 502


# =============================================================================
# MODULE 2: DOMAIN INTELLIGENCE (RDAP, DNS, TLS, REDIRECTS)
# =============================================================================

def test_domain_intelligence_rdap_parsing_and_age_calculation():
    """Module 2: Calculates domain age in days from RDAP registration date."""
    engine = DomainIntelligenceEngine()
    fake_rdap_payload = {
        "handle": "example.com",
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "MarkMonitor Inc."]]],
            }
        ],
        "events": [
            {"eventAction": "registration", "eventDate": "2010-01-15T00:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2030-01-15T00:00:00Z"},
        ],
        "status": ["clientTransferProhibited"],
    }
    with patch("httpx.Client.get") as mock_get:
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = fake_rdap_payload
        mock_get.return_value = mock_resp

        rdap = engine.collect_rdap("target-domain.com")
        assert rdap.status == "available"
        assert rdap.registrar == "MarkMonitor Inc."
        assert rdap.domain_age_days is not None
        assert rdap.domain_age_days > 365 * 10
        assert "clientTransferProhibited" in rdap.status_codes


def test_domain_intelligence_handles_unavailable_data_neutrally():
    """Module 2: Unavailable RDAP or closed TLS port is NOT assumed suspicious."""
    engine = DomainIntelligenceEngine()
    with patch("httpx.Client.get", side_effect=Exception("Connection refused")):
        rdap = engine.collect_rdap("offline-target.com")
        assert rdap.status == "unavailable"
        assert rdap.domain_age_days is None

    with patch("socket.create_connection", side_effect=Exception("Port 443 closed")):
        tls = engine.collect_tls("plain-http-target.com")
        assert tls.status == "unavailable"
        assert tls.is_self_signed is False


def test_domain_intelligence_redirect_chain_detects_cross_domain_jump():
    """Module 2: Tracks redirect hops and flags cross-domain jumps."""
    engine = DomainIntelligenceEngine()
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 80))]):
        with patch("httpx.Client.get") as mock_get:
            hop1 = MagicMock()
            hop1.status_code = 301
            hop1.headers = {"location": "https://deceptive-landing.xyz/login"}

            hop2 = MagicMock()
            hop2.status_code = 200
            hop2.headers = {}

            mock_get.side_effect = [hop1, hop2]

            redirs = engine.trace_redirects("http://initial-domain.com")
            assert redirs.total_hops == 2
            assert redirs.has_cross_domain_jump is True
            assert redirs.final_url == "https://deceptive-landing.xyz/login"


# =============================================================================
# MODULE 3: IMPERSONATION & HOMOGLYPH DETECTION
# =============================================================================

def test_edit_distance_and_similarity_metrics():
    """Module 3: Generalized Levenshtein and Damerau transposition distance."""
    # Exact match
    assert damerau_levenshtein_distance("paypal", "paypal") == 0
    assert string_similarity_ratio("paypal", "paypal") == 1.0

    # Single transposition (Damerau distance = 1)
    # 'paypla' vs 'paypal'
    assert damerau_levenshtein_distance("paypla", "paypal") == 1
    assert string_similarity_ratio("paypla", "paypal") > 0.80

    # Insertion
    # 'paypaal' vs 'paypal'
    assert damerau_levenshtein_distance("paypaal", "paypal") == 1
    assert string_similarity_ratio("paypaal", "paypal") >= 0.85

    # Omission
    # 'pyal' vs 'paypal'
    assert damerau_levenshtein_distance("pyal", "paypal") == 2


def test_homoglyph_and_unicode_confusable_detection():
    """Module 3: Maps Cyrillic/Greek lookalikes to Latin skeleton and detects mixed scripts."""
    # Cyrillic small 'а' (U+0430) instead of Latin 'a' (U+0061)
    cyrillic_a = "\u0430"
    spoofed = f"p{cyrillic_a}yp{cyrillic_a}l"

    skeleton, subs = normalize_homoglyphs(spoofed)
    assert skeleton == "paypal"
    assert len(subs) == 2
    assert subs[0]["char"] == cyrillic_a
    assert subs[0]["replacement"] == "a"

    # Mixed script
    assert has_mixed_scripts(spoofed) is True
    assert has_mixed_scripts("paypal") is False


def test_subdomain_keyword_stuffing_and_brand_displacement():
    """Module 3: Detects brand name placed in subdomain when root domain is foreign."""
    detector = ImpersonationDetector(protected_brands=["paypal", "google"])

    # Brand in subdomain
    rep = detector.analyze("https://paypal.com.account-update.xyz/login")
    assert rep.is_impersonation_suspected is True
    stuffing_signals = [s for s in rep.signals if s.technique == "subdomain_stuffing"]
    assert len(stuffing_signals) > 0
    assert stuffing_signals[0].target_brand == "paypal"
    assert "account" in rep.subdomain_risk_tokens or "update" in rep.subdomain_risk_tokens


def test_analyst_supplied_protected_brands_without_hardcoded_logic():
    """Module 3: Compares against custom analyst-supplied brand list without hardcoding."""
    # Analyst specifies a custom proprietary enterprise portal: "acmecorp"
    detector = ImpersonationDetector(protected_brands=["acmecorp"])

    # Attack domain typosquatting "acmecorp" -> "acmcorp.net"
    rep = detector.analyze("https://acmcorp.net/auth")
    assert rep.is_impersonation_suspected is True
    typo_signals = [s for s in rep.signals if s.target_brand == "acmecorp"]
    assert len(typo_signals) > 0
    assert typo_signals[0].technique == "typosquatting"
    assert typo_signals[0].similarity_score >= 0.85

    # Completely unrelated domain
    rep_unrelated = detector.analyze("https://weather-forecast.org/")
    assert rep_unrelated.is_impersonation_suspected is False
    assert rep_unrelated.max_impersonation_score < 0.50


# =============================================================================
# MODULE 4: SAFE CONTENT ANALYSIS & SSRF PROTECTIONS
# =============================================================================

def test_safe_content_analysis_blocks_private_and_loopback_ips():
    """Module 4: SSRF protections block private, loopback, and link-local destinations."""
    analyzer = SafeContentAnalyzer()

    # Loopback IP
    assert is_safe_public_ip("127.0.0.1") is False
    assert is_safe_public_ip("::1") is False

    # RFC 1918 Private IPs
    assert is_safe_public_ip("10.0.0.1") is False
    assert is_safe_public_ip("172.16.5.10") is False
    assert is_safe_public_ip("192.168.1.100") is False

    # Link-local & cloud metadata
    assert is_safe_public_ip("169.254.169.254") is False

    # Documentation ranges
    assert is_safe_public_ip("192.0.2.1") is False
    assert is_safe_public_ip("203.0.113.5") is False

    # Valid Public IP
    assert is_safe_public_ip("8.8.8.8") is True
    assert is_safe_public_ip("93.184.216.34") is True

    # Test SSRF block in analyzer
    with patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 80))]):
        rep = analyzer.analyze("http://internal-service.local/status")
        assert rep.status == "ssrf_blocked"


def test_safe_content_analysis_blocks_binary_executables_and_extracts_metadata():
    """Module 4: Blocks binary downloads; safely extracts titles and credential forms."""
    analyzer = SafeContentAnalyzer()

    # Blocked executable extension
    rep_exe = analyzer.analyze("https://example.com/payload.exe")
    assert rep_exe.status == "unsupported_content_type"

    # HTML page with password field
    sample_html = """
    <!DOCTYPE html>
    <html>
      <head><title>Secure Account Login</title></head>
      <body>
        <h1>Sign In</h1>
        <form action="/login" method="POST">
          <input type="text" name="username" />
          <input type="password" name="password" />
          <input type="submit" value="Log In" />
        </form>
      </body>
    </html>
    """
    report = ContentAnalysisReport(url="https://legit.example.com/login", retrieved_at="2026-11-04T00:00:00Z")
    analyzer._extract_html_signals(sample_html, "https://legit.example.com/login", report)
    assert report.title == "Secure Account Login"
    assert report.forms_count == 1
    assert report.has_password_field is True
    assert report.has_credential_form is True


# =============================================================================
# MODULE 5: FINAL FORENSIC RISK ASSESSMENT & OUTCOME STATES
# =============================================================================

def test_final_risk_assessment_known_threat():
    """Module 5: Confirmed threat in Google Safe Browsing results in KNOWN_THREAT."""
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url=TEST_URL_MALWARE,
        domain="malware.testing.google.test",
        request_id="req-1",
        retrieved_at="2026-11-04T00:00:00Z",
        status="THREAT_MATCH",
        is_threat=True,
        threat_types=["MALWARE"],
    )
    assessment = engine.evaluate(
        target_url=TEST_URL_MALWARE,
        domain="malware.testing.google.test",
        request_id="req-1",
        reputation=rep,
    )
    assert assessment.outcome_state == OUTCOME_KNOWN_THREAT
    assert assessment.risk_level == "critical"
    assert assessment.risk_score >= 80
    assert assessment.evidence_uid.startswith("EVD-RISK-")
    assert assessment.content_hash is not None


def test_final_risk_assessment_suspicious_indicators_despite_clean_reputation():
    """Module 5: Homoglyph or brand typosquatting yields SUSPICIOUS_INDICATORS even if feed is clean."""
    engine = RiskAssessmentEngine()
    # Safe Browsing has NO record of this zero-day phishing link
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://xn--pypal-4ve.com/login",
        domain="xn--pypal-4ve.com",
        request_id="req-2",
        retrieved_at="2026-11-04T00:00:00Z",
        status="NO_THREAT_MATCH",
        is_threat=False,
    )
    # Impersonation detector flags Cyrillic homoglyphs
    detector = ImpersonationDetector(protected_brands=["paypal"])
    imp = detector.analyze("https://xn--pypal-4ve.com/login")
    assert imp.is_impersonation_suspected is True

    assessment = engine.evaluate(
        target_url="https://xn--pypal-4ve.com/login",
        domain="xn--pypal-4ve.com",
        request_id="req-2",
        reputation=rep,
        impersonation=imp,
    )
    # CRITICAL FORENSIC RULE: Must NOT be declared clean!
    assert assessment.outcome_state == OUTCOME_SUSPICIOUS_INDICATORS
    assert assessment.risk_score >= 40
    assert any(obs.category == "impersonation" for obs in assessment.contributing_observations)


def test_final_risk_assessment_no_known_threat_match_for_normal_domain():
    """Module 5: Clean reputation and no suspicious indicators yields NO_KNOWN_THREAT_MATCH."""
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://example.com/",
        domain="example.com",
        request_id="req-3",
        retrieved_at="2026-11-04T00:00:00Z",
        status="NO_THREAT_MATCH",
        is_threat=False,
    )
    detector = ImpersonationDetector(protected_brands=["paypal", "google"])
    imp = detector.analyze("https://example.com/")

    intel = DomainIntelligenceEngine().collect_all("https://example.com/")
    assessment = engine.evaluate(
        target_url="https://example.com/",
        domain="example.com",
        request_id="req-3",
        reputation=rep,
        intelligence=intel,
        impersonation=imp,
    )
    assert assessment.outcome_state == OUTCOME_NO_KNOWN_THREAT_MATCH
    assert assessment.risk_level in ("clean", "low")
    assert assessment.risk_score < 40


def test_final_risk_assessment_inconclusive_when_provider_fails_and_no_data():
    """Module 5: Provider failure with no conclusive domain telemetry evaluates to INCONCLUSIVE."""
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://unreachable-host.org/",
        domain="unreachable-host.org",
        request_id="req-4",
        retrieved_at="2026-11-04T00:00:00Z",
        status="TIMEOUT",
        error_message="Connection timed out",
    )
    assessment = engine.evaluate(
        target_url="https://unreachable-host.org/",
        domain="unreachable-host.org",
        request_id="req-4",
        reputation=rep,
    )
    assert assessment.outcome_state == OUTCOME_INCONCLUSIVE
    assert assessment.risk_level == "unknown"


# =============================================================================
# END-TO-END DOMAIN SERVICE & FASTAPI INTEGRATION
# =============================================================================

def test_domain_service_end_to_end_investigation_persists_evidence(db_session):
    """End-to-end: DomainService.lookup_domain stores multi-source intelligence in database."""
    svc = DomainService()
    mock_sb = MagicMock()
    mock_sb.api_key = "test-key"
    mock_sb.search_urls.return_value = {
        "threats": [],
        "threat_types": [],
        "cache_duration": "300s",
        "raw_response": {"threats": [], "cacheDuration": "300s"},
        "http_status": 200,
    }
    svc.provider = mock_sb

    # Investigate a lookalike domain with a protected brand
    target = "https://paypaal-login.update-secure.org/auth"
    rec = svc.lookup_domain(
        raw_input=target,
        db=db_session,
        protected_brands=["paypal"],
        bypass_cache=True,
    )
    assert rec is not None
    assert rec.url == target

    # Verify multi-source JSON columns are populated
    raw_payload = json.loads(rec.raw_response_json)
    assert raw_payload.get("outcome_state") == OUTCOME_SUSPICIOUS_INDICATORS
    assert raw_payload.get("risk_score") >= 40
    assert "impersonation" in raw_payload
    assert "intelligence" in raw_payload
    assert "observations" in raw_payload

    # Convert to API schema
    schema = DomainService.record_to_schema(rec)
    assert schema.outcome_state == OUTCOME_SUSPICIOUS_INDICATORS
    assert schema.risk_score >= 40
    assert len(schema.contributing_observations) > 0
    assert schema.audit_record_digest == rec.content_hash
