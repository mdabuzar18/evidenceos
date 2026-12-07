"""Unit and UI tests for URLCheckerModule (www.*, http://, https://, and phishing heuristics)."""

import pytest

from app.domains.url_checker import URLCheckerModule
from desktop.views.domain_view import DomainReputationView


def test_url_checker_supports_www_and_http_variants():
    # 1. Bare www.* input
    r_www = URLCheckerModule.check_url("www.example.com/login")
    assert r_www["has_www"] is True
    assert r_www["scheme"] == "http"
    assert r_www["apex_host"] == "example.com"
    assert r_www["variants"]["http"] == "http://www.example.com/login"
    assert r_www["variants"]["https"] == "https://www.example.com/login"
    assert r_www["variants"]["non_www"] == "http://example.com/login"
    assert any(f["check"] == "Plaintext HTTP Transport" for f in r_www["findings"])
    assert any(f["check"] == "Sensitive Lure Keywords in Path/Query" for f in r_www["findings"])

    # 2. Explicit http:// input without www
    r_http = URLCheckerModule.check_url("http://portal.corp.local:8080/status")
    assert r_http["scheme"] == "http"
    assert r_http["has_www"] is False
    assert r_http["port"] == 8080
    assert r_http["variants"]["www"] == "http://www.portal.corp.local:8080/status"
    assert r_http["variants"]["https"] == "https://portal.corp.local:8080/status"

    # 3. Clean https://www.* input
    r_https = URLCheckerModule.check_url("https://www.google.com/")
    assert r_https["scheme"] == "https"
    assert r_https["has_www"] is True
    assert r_https["genuineness"] == "GENUINE"
    assert r_https["risk_score"] == 0
    assert r_https["verdict"] == "SAFE"

    # 4. Lookalike typosquatting impersonation check
    r_typo = URLCheckerModule.check_url("https://www.paypa1.com/login")
    assert r_typo["genuineness"] == "SUSPECTED_IMPERSONATION"
    assert r_typo["impersonation_score"] > 0
    assert any(f["check"] == "Genuineness / Brand Impersonation" for f in r_typo["findings"])


def test_url_checker_registration_and_dns_mocked(monkeypatch):
    from app.domains.intelligence import DNSInfo, DomainIntelligenceReport, RDAPInfo, RedirectInfo, TLSInfo

    fake_report = DomainIntelligenceReport(
        domain="example.com",
        target_url="https://www.example.com/",
        retrieved_at="2026-12-03T00:00:00Z",
        redirects=RedirectInfo(initial_url="https://www.example.com/", final_url="https://www.example.com/"),
        rdap=RDAPInfo(
            status="available",
            registrar="Example Registrar Inc.",
            created_date="2026-11-25T00:00:00Z",
            expires_date="2027-11-25T00:00:00Z",
            domain_age_days=8,
            data_available=True,
        ),
        dns=DNSInfo(status="resolved", ipv4_addresses=["93.184.216.34"], ns_records=["ns1.example.com"]),
        tls=TLSInfo(
            status="available",
            issuer_org="DigiCert Inc",
            subject_cn="www.example.com",
            valid_to="2027-01-01",
            verification_result="VERIFIED_VALID",
        ),
    )
    monkeypatch.setattr("app.domains.intelligence.DomainIntelligenceEngine.collect_all", lambda self, url: fake_report)

    res = URLCheckerModule.check_url("www.example.com", inspect_registration=True)
    assert res["registration"]["registrar"] == "Example Registrar Inc."
    assert res["registration"]["domain_age_days"] == 8
    assert res["dns"]["ipv4"] == ["93.184.216.34"]
    assert res["tls"]["issuer"] == "DigiCert Inc"
    assert any(f["check"] == "Newly Registered Domain" for f in res["findings"])


def test_url_checker_detects_high_risk_phishing_and_ip_urls():
    r_ip = URLCheckerModule.check_url("http://198.51.100.22/verify-wallet")
    assert r_ip["is_ip"] is True
    assert r_ip["risk_score"] >= 60
    assert r_ip["verdict"] == "HIGH_RISK"

    r_homograph = URLCheckerModule.check_url("http://xn--pple-43d.tk/signin")
    assert r_homograph["verdict"] == "HIGH_RISK"
    checks = {f["check"] for f in r_homograph["findings"]}
    assert "IDN / Punycode Homograph" in checks
    assert "High-Risk TLD" in checks


def test_url_checker_button_present_in_domain_view(qapp):
    view = DomainReputationView()
    assert hasattr(view, "btn_url_checker")
    assert "URL Checker" in view.btn_url_checker.text()
    view.deleteLater()
    qapp.processEvents()
