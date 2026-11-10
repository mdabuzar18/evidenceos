"""
Automated Verification Suite for Multi-Source Domain Intelligence Accuracy.

Tests all 16 specified scenarios:
1. No protected brands configured (NOT_EVALUATED, no clean claim)
2. Brand similarity detected (quantified score and alert)
3. No brand similarity detected (evaluated against reference set, 0 alerts)
4. RDAP unavailable (handled neutrally, no assumption of safety or suspicion)
5. Missing registration creation date (domain age is None)
6. TLS verification failure / unavailable (never clean, status TLS_UNAVAILABLE)
7. Multiple redirects traced (chain recorded accurately)
8. Redirect to private IP blocked by SSRF (safe public IP validation)
9. HTTP 301 without final content (CONTENT_NOT_FULLY_ANALYSED, no false 0 forms)
10. Successful final content retrieval with forms and password detection
11. SSRF blocked destination (non-public IP blocked)
12. Google HTTP 200 without threats (NO_KNOWN_THREAT_MATCH, lookup proven)
13. Google HTTP 200 with threats (THREAT_MATCH_FOUND)
14. Provider unavailable (502/503/timeout never treated as clean)
15. Incomplete source coverage (INCONCLUSIVE outcome)
16. Risk score explainable breakdown (7 traceable categories)
"""
import socket
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.domains.content_analyzer import SafeContentAnalyzer, ContentAnalysisReport
from app.domains.impersonation import ImpersonationDetector, ImpersonationReport
from app.domains.intelligence import DomainIntelligenceEngine, DomainIntelligenceReport, RDAPInfo, DNSInfo, TLSInfo, RedirectInfo
from app.domains.reputation import ReputationResult
from app.domains.risk_assessment import (
    RiskAssessmentEngine,
    OUTCOME_KNOWN_THREAT,
    OUTCOME_SUSPICIOUS_INDICATORS,
    OUTCOME_NO_KNOWN_THREAT_MATCH,
    OUTCOME_INCONCLUSIVE,
)
from app.domains.safebrowsing import GoogleSafeBrowsingProvider, GoogleSafeBrowsingError


# 1. No protected brands configured -> NOT_EVALUATED
def test_01_no_protected_brands_not_evaluated():
    detector = ImpersonationDetector(protected_brands=None)
    report = detector.analyze("https://target-domain.net/login")

    assert report.evaluation_status == "NOT_EVALUATED"
    assert "No protected brand comparison set was provided" in report.evaluation_reason
    assert report.max_impersonation_score == 0.0
    assert report.is_impersonation_suspected is False


# 2. Brand similarity detected -> EVALUATED with alerts
def test_02_brand_similarity_detected():
    detector = ImpersonationDetector(protected_brands=["paypal", "google"])
    report = detector.analyze("https://paypa1-security.com/")

    assert report.evaluation_status == "EVALUATED"
    assert report.max_impersonation_score >= 0.70
    assert len(report.signals) > 0
    assert report.is_impersonation_suspected is True


# 3. No brand similarity detected when brands provided
def test_03_no_brand_similarity_detected_clean_set():
    detector = ImpersonationDetector(protected_brands=["acme-corp", "contoso"])
    report = detector.analyze("https://unrelated-domain.org/")

    assert report.evaluation_status == "EVALUATED"
    assert report.max_impersonation_score < 0.60
    assert len(report.signals) == 0
    assert report.is_impersonation_suspected is False


# 4. RDAP unavailable -> neutral, error captured, no age calculated
def test_04_rdap_unavailable_handled_neutrally():
    engine = DomainIntelligenceEngine()
    with patch("httpx.Client.get", side_effect=Exception("RDAP timeout")):
        rdap = engine.collect_rdap("offline-target.com")

    assert rdap.status == "unavailable"
    assert rdap.data_available is False
    assert rdap.domain_age_days is None
    assert "RDAP lookup failed" in (rdap.error_message or "")


# 5. Missing registration creation date -> age is None
def test_05_missing_registration_creation_date():
    engine = DomainIntelligenceEngine()
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "handle": "DOMAIN-123",
        "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "GoDaddy"]]]}],
        "events": [{"eventAction": "expiration", "eventDate": "2027-01-01T00:00:00Z"}],
    }

    with patch("httpx.Client.get", return_value=mock_resp):
        rdap = engine.collect_rdap("nodate-domain.com")

    assert rdap.status == "available"
    assert rdap.created_date is None
    assert rdap.domain_age_days is None
    assert rdap.registrar == "GoDaddy"


# 6. TLS verification failure / unavailable -> TLS_UNAVAILABLE, never CLEAN
def test_06_tls_unavailable_never_clean():
    engine = DomainIntelligenceEngine()
    with patch("socket.getaddrinfo", return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]), \
         patch("socket.create_connection", side_effect=Exception("Connection refused")):
        tls = engine.collect_tls("notls-domain.com")

    assert tls.status == "unavailable"
    assert tls.verification_result == "TLS_UNAVAILABLE"
    assert "TLS handshake failed" in (tls.connection_error or "")
    assert tls.valid_from is None


# 7. Multiple redirects traced accurately
def test_07_multiple_redirects_traced():
    engine = DomainIntelligenceEngine()

    resp_hop1 = MagicMock()
    resp_hop1.status_code = 301
    resp_hop1.headers = {"location": "https://hop2.example.com/"}

    resp_hop2 = MagicMock()
    resp_hop2.status_code = 302
    resp_hop2.headers = {"location": "https://final.example.com/login"}

    resp_final = MagicMock()
    resp_final.status_code = 200
    resp_final.headers = {}

    with patch("app.domains.intelligence.is_safe_public_ip", return_value=True), \
         patch("httpx.Client.get", side_effect=[resp_hop1, resp_hop2, resp_final]):
        redirs = engine.trace_redirects("https://start.example.com/")

    assert redirs.total_hops == 3
    assert len(redirs.hops) == 3
    assert redirs.final_url == "https://final.example.com/login"
    assert redirs.has_cross_domain_jump is True
    assert redirs.final_destination_reached is True


# 8. Redirect to private IP blocked by SSRF
def test_08_redirect_to_private_ip_blocked_by_ssrf():
    engine = DomainIntelligenceEngine()

    resp_hop1 = MagicMock()
    resp_hop1.status_code = 302
    resp_hop1.headers = {"location": "http://192.168.1.10/admin"}

    def mock_getaddrinfo(host, port, *args, **kwargs):
        if host == "192.168.1.10":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.10", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    with patch("httpx.Client.get", return_value=resp_hop1), \
         patch("socket.getaddrinfo", side_effect=mock_getaddrinfo):
        redirs = engine.trace_redirects("https://start.example.com/")

    assert redirs.total_hops == 1
    assert redirs.final_destination_reached is False
    assert redirs.hops[0].ssrf_check == "BLOCKED_PRIVATE_IP"


# 9. HTTP 301 without final content -> CONTENT_NOT_FULLY_ANALYSED
def test_09_http_301_without_final_content():
    analyzer = SafeContentAnalyzer()

    resp_301 = MagicMock()
    resp_301.status_code = 301
    resp_301.headers = {"location": "https://other.com/landing", "content-type": "text/html"}
    resp_301.iter_bytes.return_value = [b"301 Moved Permanently"]

    with patch.object(analyzer, "_resolve_and_validate_ssrf", return_value=(True, "93.184.216.34", None)), \
         patch("httpx.Client.stream", return_value=MagicMock(__enter__=MagicMock(return_value=resp_301), __exit__=MagicMock())):
        report = analyzer.analyze("https://flipkart.com/")

    assert report.status == "CONTENT_NOT_FULLY_ANALYSED"
    assert report.title is None
    assert report.forms_count is None
    assert report.has_password_field is False
    assert report.ssrf_fetch_controls == "PASSED"
    assert "final landing page content not inspected" in report.analysis_summary


# 10. Successful final content retrieval with forms and password inputs
def test_10_successful_content_retrieval_with_forms_and_passwords():
    analyzer = SafeContentAnalyzer()
    html_body = b"""
    <!DOCTYPE html>
    <html>
      <head><title>Secure Portal Login</title></head>
      <body>
        <form action="/auth" method="POST">
          <input type="text" name="username" />
          <input type="password" name="password" />
          <button type="submit">Sign In</button>
        </form>
      </body>
    </html>
    """

    resp_200 = MagicMock()
    resp_200.status_code = 200
    resp_200.headers = {"content-type": "text/html"}
    resp_200.iter_bytes.return_value = [html_body]

    with patch.object(analyzer, "_resolve_and_validate_ssrf", return_value=(True, "93.184.216.34", None)), \
         patch("httpx.Client.stream", return_value=MagicMock(__enter__=MagicMock(return_value=resp_200), __exit__=MagicMock())):
        report = analyzer.analyze("https://portal.example.com/login")

    assert report.status == "analyzed"
    assert report.title == "Secure Portal Login"
    assert report.forms_count == 1
    assert report.has_password_field is True
    assert report.has_credential_form is True
    assert report.ssrf_fetch_controls == "PASSED"


# 11. SSRF blocked destination (resolves to private IP)
def test_11_ssrf_blocked_destination():
    analyzer = SafeContentAnalyzer()

    with patch.object(analyzer, "_resolve_and_validate_ssrf", return_value=(False, "10.0.0.5", "SSRF blocked: Host resolves to non-public destination (10.0.0.5)")):
        report = analyzer.analyze("https://internal-service.local/")

    assert report.status == "ssrf_blocked"
    assert report.ssrf_fetch_controls == "BLOCKED"
    assert "SSRF blocked" in report.analysis_summary
    assert report.forms_count is None


# 12. Google HTTP 200 without threats -> NO_KNOWN_THREAT_MATCH
def test_12_google_safe_browsing_clean_threat_match():
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://example.com/",
        domain="example.com",
        request_id="req-200-clean",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        query_type="LIVE_QUERY",
        status="NO_THREAT_MATCH",
        is_threat=False,
        http_status=200,
    )

    assessment = engine.evaluate(
        target_url="https://example.com/",
        domain="example.com",
        request_id="req-200-clean",
        reputation=rep,
    )

    assert assessment.outcome_state == OUTCOME_NO_KNOWN_THREAT_MATCH
    assert assessment.risk_level in ("clean", "low")
    assert assessment.risk_score == 0
    assert any("No active threat list match" in f for f in assessment.factors_reducing_risk)


# 13. Google HTTP 200 with threats -> KNOWN_THREAT
def test_13_google_safe_browsing_threat_match():
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://malware-sample.com/",
        domain="malware-sample.com",
        request_id="req-200-threat",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        query_type="LIVE_QUERY",
        status="THREAT_MATCH",
        is_threat=True,
        threat_types=["MALWARE"],
        http_status=200,
    )

    assessment = engine.evaluate(
        target_url="https://malware-sample.com/",
        domain="malware-sample.com",
        request_id="req-200-threat",
        reputation=rep,
    )

    assert assessment.outcome_state == OUTCOME_KNOWN_THREAT
    assert assessment.risk_level == "critical"
    assert assessment.risk_score >= 80
    assert any("Confirmed threat match" in f for f in assessment.factors_increasing_risk)


# 14. Provider unavailable (never treated as clean)
def test_14_provider_unavailable_never_treated_as_clean():
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://some-target.com/",
        domain="some-target.com",
        request_id="req-err",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        query_type="LIVE_QUERY",
        status="ERROR",
        is_threat=False,
        http_status=502,
        error_message="HTTP 502 Bad Gateway",
    )

    assessment = engine.evaluate(
        target_url="https://some-target.com/",
        domain="some-target.com",
        request_id="req-err",
        reputation=rep,
    )

    assert assessment.outcome_state == OUTCOME_INCONCLUSIVE
    assert assessment.risk_level == "unknown"
    assert any("Threat intelligence lookup unavailable" in u for u in assessment.unresolved_information)


# 15. Incomplete source coverage -> INCONCLUSIVE
def test_15_incomplete_source_coverage_inconclusive():
    engine = RiskAssessmentEngine()
    # No reputation provided at all
    assessment = engine.evaluate(
        target_url="https://untested-site.org/",
        domain="untested-site.org",
        request_id="req-inconclusive",
        reputation=None,
    )

    assert assessment.outcome_state == OUTCOME_INCONCLUSIVE
    assert assessment.risk_level == "unknown"
    assert len(assessment.unresolved_information) > 0


# 16. Risk score explainable breakdown across 7 categories
def test_16_risk_score_explainable_breakdown():
    engine = RiskAssessmentEngine()
    rep = ReputationResult(
        provider="google_safe_browsing_v5",
        target_url="https://example.com/",
        domain="example.com",
        request_id="req-16",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        query_type="LIVE_QUERY",
        status="NO_THREAT_MATCH",
        is_threat=False,
        http_status=200,
    )
    rdap = RDAPInfo(domain="example.com", status="available", domain_age_days=10, created_date="2026-10-25T00:00:00Z", data_available=True)
    intel = DomainIntelligenceReport(
        target_url="https://example.com/",
        domain="example.com",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        rdap=rdap,
        dns=DNSInfo(domain="example.com", status="resolved", a_records=["93.184.216.34"]),
        tls=TLSInfo(status="available", issuer_cn="DigiCert Global Root G2", verification_result="VERIFIED_VALID"),
        redirects=RedirectInfo(initial_url="https://example.com/", final_url="https://example.com/", total_hops=0),
    )

    assessment = engine.evaluate(
        target_url="https://example.com/",
        domain="example.com",
        request_id="req-16",
        reputation=rep,
        intelligence=intel,
    )

    assert "threat_intel" in assessment.category_scores
    assert "registration" in assessment.category_scores
    assert "dns" in assessment.category_scores
    assert "tls" in assessment.category_scores
    assert "redirects" in assessment.category_scores
    assert "impersonation" in assessment.category_scores
    assert "content" in assessment.category_scores

    assert assessment.category_scores["registration"] == 30  # domain < 14 days
    assert assessment.risk_score == 30
    assert any("registered very recently" in f for f in assessment.factors_increasing_risk)
    assert any("No active threat list match" in f for f in assessment.factors_reducing_risk)
