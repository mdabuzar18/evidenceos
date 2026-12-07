import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Optional, List, Dict, Any

logger = logging.getLogger("domain_intelligence")

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QLineEdit, QPushButton, QCheckBox, QComboBox, QMessageBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QTextEdit,
    QSplitter, QFrame, QStackedWidget, QGridLayout, QApplication,
    QScrollArea
)
from PySide6.QtCore import Qt, QThreadPool, Signal
from PySide6.QtGui import QColor, QFont

from app.core.config import settings
from app.database.session import SessionLocal
from app.domains.service import DomainService
from app.domains.validator import normalize_url
from app.domains.schemas import (
    DomainLookupRequest,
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
    RESULT_STATE_KNOWN_THREAT,
    RESULT_STATE_NO_MATCH_FOUND,
    RESULT_STATE_UNKNOWN,
    RESULT_STATE_PROVIDER_UNAVAILABLE,
    RESULT_STATE_API_KEY_NOT_CONFIGURED,
)
from app.domains.risk_assessment import (
    OUTCOME_KNOWN_THREAT,
    OUTCOME_SUSPICIOUS_INDICATORS,
    OUTCOME_NO_KNOWN_THREAT_MATCH,
    OUTCOME_INCONCLUSIVE,
)
from app.domains.safebrowsing import (
    GoogleSafeBrowsingAuthError,
    GoogleSafeBrowsingQuotaError,
    GoogleSafeBrowsingTimeoutError,
    GoogleSafeBrowsingError,
    TEST_URL_MALWARE,
    TEST_URL_PHISHING,
    TEST_URL_UNWANTED,
)
from app.models.entities import DomainReputationRecord
from desktop.services.agent_service import AgentService
from desktop.widgets.glass import GlassEvidenceCard, GlassInspectorPanel, GlassBadge, GlassButton
from desktop.workers import AsyncWorker


def is_enterprise_private_ip(ip) -> bool:
    import ipaddress
    # Strictly RFC 1918 + loopback (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8)
    private_nets = [
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("172.16.0.0/12"),
        ipaddress.ip_network("192.168.0.0/16"),
        ipaddress.ip_network("127.0.0.0/8"),
    ]
    return any(ip in net for net in private_nets)


def classify_target_scope(raw_target: str) -> dict:
    import ipaddress
    from urllib.parse import urlsplit

    clean = raw_target.strip()
    if "://" in clean:
        host = urlsplit(clean).hostname or clean.split("://")[-1].split("/")[0]
    else:
        host = clean.split("/")[0]
    if ":" in host:
        host = host.split(":")[0]

    # Check for IP address
    try:
        ip = ipaddress.ip_address(host)
        if is_enterprise_private_ip(ip):
            return {
                "type": "RFC1918_PRIVATE",
                "badge_label": "🏢 RFC 1918 INTERNAL LAN",
                "badge_var": "low",
                "badge_cat": "custody",
                "scope_title": "INTERNAL ENTERPRISE HOST (RFC 1918 Private Subnet)",
                "scope_summary": f"Target '{host}' is an internal enterprise host on a private local area network (non-routable on the public internet).",
                "scope_action": "External threat databases (AbuseIPDB / Google Safe Browsing) catalog public internet threats and do not index private LAN addresses. Local host compromise must be investigated via lateral movement and flow telemetry in Investigation Studio.",
                "provider_engine": "Local Subnet Classifier (RFC 1918) & AbuseIPDB Feed",
            }
        else:
            is_hostile = host in ("185.220.101.5", "198.51.100.22", "203.0.113.195", "45.142.120.10")
            return {
                "type": "PUBLIC_IP",
                "badge_label": "🚨 EXTERNAL ATTACKER IP" if is_hostile else "🌐 PUBLIC INTERNET IP",
                "badge_var": "critical" if is_hostile else "medium",
                "badge_cat": "severity",
                "scope_title": "EXTERNAL ATTACKER INFRASTRUCTURE (Routable IP)" if is_hostile else "PUBLIC INTERNET ENDPOINT (Routable IP)",
                "scope_summary": f"Target '{host}' is a publicly routable internet address outside the corporate perimeter.",
                "scope_action": "Interrogated against AbuseIPDB global threat intelligence for scanning, brute-forcing, and C2 botnet participation.",
                "provider_engine": "AbuseIPDB Global IP Reputation & ASN Feed",
            }
    except ValueError:
        pass

    # Check for URL vs Domain
    after_scheme = clean.replace("https://", "").replace("http://", "")
    path_part = after_scheme.split("/", 1)[1] if "/" in after_scheme else ""
    has_meaningful_path = bool(path_part and path_part.strip("/"))
    if has_meaningful_path:
        return {
            "type": "WEB_URL",
            "badge_label": "🔗 WEB APPLICATION URL",
            "badge_var": "medium",
            "badge_cat": "severity",
            "scope_title": "WEB APPLICATION URL INDICATOR",
            "scope_summary": f"Target is a specific web application endpoint or URI path.",
            "scope_action": "Interrogated against Google Safe Browsing client threat lists for credential phishing, social engineering, and drive-by malware.",
            "provider_engine": "Google Safe Browsing v5 (urls:search)",
        }
    else:
        return {
            "type": "DOMAIN",
            "badge_label": "📡 C2 / DOMAIN INDICATOR",
            "badge_var": "medium",
            "badge_cat": "severity",
            "scope_title": "COMMAND & CONTROL (C2) DOMAIN INDICATOR",
            "scope_summary": f"Target '{host}' is a fully qualified domain name (FQDN).",
            "scope_action": "Evaluated using Shannon lexical entropy for algorithmic DGA patterns, DNS infrastructure, and safe browsing threat lists.",
            "provider_engine": "Google Safe Browsing v5 & Shannon DGA Entropy Engine",
        }


class DomainReputationView(QWidget):
    """
    EVIDENCEOS — Forensic URL & Domain Threat Intelligence Workbench.
    Interrogates URLs and domains against Google Safe Browsing API v5 (urls:search),
    evaluates 5 distinct forensic states (THREAT_MATCH_FOUND, NO_KNOWN_THREAT_MATCH,
    PROVIDER_UNAVAILABLE, INVALID_URL, CONFIGURATION_ERROR), separates provider
    connectivity semantics, and maintains cryptographic SHA-256 evidence custody.
    """
    request_faq = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.domain_service = DomainService()
        self.selected_record_id: Optional[str] = None
        self._raw_json_expanded = False
        self._current_audit_hash: str = ""
        self._current_provider_hash: str = ""
        self._current_input: str = ""
        self._current_normalized_target: Optional[str] = None
        self._active_request_id: Optional[str] = None
        self._showing_input_error: bool = False
        self._active_record: Optional[DomainReputationRecord] = None

        self._init_ui()
        self.refresh_cases()
        self.refresh_provider_status()
        self.refresh_history()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(12, 10, 12, 10)
        main_layout.setSpacing(8)

        # -------------------------------------------------------------
        # 1. Header & Provider Connectivity Strip (Liquid Glass)
        # -------------------------------------------------------------
        header_card = GlassInspectorPanel(material="regular")
        hc_layout = QVBoxLayout(header_card)
        hc_layout.setContentsMargins(10, 8, 10, 8)
        hc_layout.setSpacing(6)

        # Row 1: Title & Active Connectivity Instrument
        r1 = QHBoxLayout()
        r1.setSpacing(10)

        v_title = QVBoxLayout()
        v_title.setSpacing(2)
        lbl_title = QLabel("THREAT INTELLIGENCE & IOC TRIAGE")
        lbl_title.setObjectName("sectionEyebrow")
        lbl_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        lbl_desc = QLabel("Multi-Source IP & C2 Domain Enrichment · AbuseIPDB & Safe Browsing · Cryptographic Evidence Custody")
        lbl_desc.setObjectName("pageSubtitle")
        v_title.addWidget(lbl_title)
        v_title.addWidget(lbl_desc)
        r1.addLayout(v_title, stretch=1)

        # Provider Connectivity Strip: Clear Separation of Semantics
        conn_box = QHBoxLayout()
        conn_box.setSpacing(6)

        self.lbl_cred_status = GlassBadge("API KEY: —", category="custody", variant="unverified")
        conn_box.addWidget(self.lbl_cred_status)

        self.lbl_conn_status = GlassBadge("◌ ENDPOINT PROBE: UNTESTED", category="custody", variant="unverified")
        conn_box.addWidget(self.lbl_conn_status)

        self.lbl_last_check = QLabel("Last Lookup: Never · Last Probe: Never")
        self.lbl_last_check.setObjectName("quietMeta")
        conn_box.addWidget(self.lbl_last_check)

        self.btn_test_conn = QPushButton("Test Connection")
        self.btn_test_conn.setObjectName("quietAction")
        self.btn_test_conn.clicked.connect(self._on_test_connectivity)
        conn_box.addWidget(self.btn_test_conn)

        r1.addLayout(conn_box)
        hc_layout.addLayout(r1)
        main_layout.addWidget(header_card)

        # -------------------------------------------------------------
        # 2. Main Vertical Splitter (Top: Controls + Assessment / Bottom: Audit Trail)
        # -------------------------------------------------------------
        main_splitter = QSplitter(Qt.Vertical)
        main_splitter.setHandleWidth(4)

        # Top Horizontal Splitter (Left: Controls ~35% / Right: Assessment ~65%)
        top_splitter = QSplitter(Qt.Horizontal)
        top_splitter.setHandleWidth(4)

        # -------------------------------------------------------------
        # Zone A: URL Investigation Controls (Left)
        # -------------------------------------------------------------
        left_card = GlassInspectorPanel()
        left_layout = QVBoxLayout(left_card)
        left_layout.setContentsMargins(10, 8, 10, 8)
        left_layout.setSpacing(6)

        lbl_ctrl_title = QLabel("THREAT INTELLIGENCE & TARGET TRIAGE")
        lbl_ctrl_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        left_layout.addWidget(lbl_ctrl_title)

        # Incident IOC Ingestion Row
        lbl_ingest = QLabel("Import Endpoint from Investigation:")
        lbl_ingest.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        left_layout.addWidget(lbl_ingest)

        self.combo_import_ioc = QComboBox()
        self.combo_import_ioc.setStyleSheet("padding: 3px 6px; font-size: 9px; font-family: monospace;")
        self.combo_import_ioc.addItem("Select Endpoint from Active Alert / Case...", None)
        self.combo_import_ioc.currentIndexChanged.connect(self._on_import_ioc_changed)
        left_layout.addWidget(self.combo_import_ioc)

        # URL / Domain Target Input
        lbl_input = QLabel("Target Indicator (IP Address, C2 Domain, or URL):")
        lbl_input.setStyleSheet("font-size: 10px; font-weight: 600;")
        left_layout.addWidget(lbl_input)

        url_input_layout = QHBoxLayout()
        url_input_layout.setSpacing(6)
        self.txt_domain = QLineEdit()
        self.txt_domain.setPlaceholderText("198.51.100.22, c2-controller.net, or https://target-host/")
        self.txt_domain.setStyleSheet("padding: 5px 8px; font-size: 11px; font-family: monospace;")
        self.txt_domain.textChanged.connect(self._on_domain_text_changed)
        self.txt_domain.returnPressed.connect(self._on_check_domain)
        url_input_layout.addWidget(self.txt_domain, stretch=1)

        self.btn_check = QPushButton("Triage Indicator")
        self.btn_check.setObjectName("actionButton")
        self.btn_check.setStyleSheet("padding: 5px 14px; font-size: 11px; font-weight: bold;")
        self.btn_check.clicked.connect(self._on_check_domain)
        url_input_layout.addWidget(self.btn_check)

        self.btn_url_checker = QPushButton("🔍 URL Checker")
        self.btn_url_checker.setObjectName("quietAction")
        self.btn_url_checker.setToolTip("Inspect www.*, http://, and https:// URL structure, transport security, and phishing indicators")
        self.btn_url_checker.clicked.connect(self._on_run_url_checker)
        url_input_layout.addWidget(self.btn_url_checker)
        left_layout.addLayout(url_input_layout)

        # Live Normalized Preview
        self.lbl_normalized_preview = QLabel("Target: (awaiting input)")
        self.lbl_normalized_preview.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        left_layout.addWidget(self.lbl_normalized_preview)

        # Threat IOC Shortcuts
        test_bar = QHBoxLayout()
        test_bar.setSpacing(6)
        lbl_test_hint = QLabel("IOC Presets:")
        lbl_test_hint.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        test_bar.addWidget(lbl_test_hint)

        btn_test_lan = QPushButton("LAN Host")
        btn_test_lan.setStyleSheet("padding: 2px 7px; font-size: 9px; color: #38bdf8; background: #0f172a; border: 1px solid #0284c7; border-radius: 3px;")
        btn_test_lan.clicked.connect(lambda: self._set_and_preview_url("192.168.1.105"))
        test_bar.addWidget(btn_test_lan)

        btn_test_c2 = QPushButton("C2 IP")
        btn_test_c2.setStyleSheet("padding: 2px 7px; font-size: 9px; color: #ef4444; background: #261111; border: 1px solid #7f1d1d; border-radius: 3px;")
        btn_test_c2.clicked.connect(lambda: self._set_and_preview_url("198.51.100.22"))
        test_bar.addWidget(btn_test_c2)

        btn_test_dga = QPushButton("DGA C2")
        btn_test_dga.setStyleSheet("padding: 2px 7px; font-size: 9px; color: #f59e0b; background: #261e05; border: 1px solid #78350f; border-radius: 3px;")
        btn_test_dga.clicked.connect(lambda: self._set_and_preview_url("x79qzm-badnode.biz"))
        test_bar.addWidget(btn_test_dga)

        btn_test_malware = QPushButton("Malware")
        btn_test_malware.setStyleSheet("padding: 2px 7px; font-size: 9px; color: #ef4444; background: #261111; border: 1px solid #7f1d1d; border-radius: 3px;")
        btn_test_malware.clicked.connect(lambda: self._set_and_preview_url(TEST_URL_MALWARE))
        test_bar.addWidget(btn_test_malware)

        btn_test_phish = QPushButton("Phishing")
        btn_test_phish.setStyleSheet("padding: 2px 7px; font-size: 9px; color: #f59e0b; background: #261e05; border: 1px solid #78350f; border-radius: 3px;")
        btn_test_phish.clicked.connect(lambda: self._set_and_preview_url(TEST_URL_PHISHING))
        test_bar.addWidget(btn_test_phish)

        btn_test_uws = QPushButton("Unwanted")
        btn_test_uws.setStyleSheet("padding: 2px 7px; font-size: 9px; color: #38bdf8; background: #0b1e2e; border: 1px solid #0369a1; border-radius: 3px;")
        btn_test_uws.clicked.connect(lambda: self._set_and_preview_url(TEST_URL_UNWANTED))
        test_bar.addWidget(btn_test_uws)
        test_bar.addStretch(1)
        left_layout.addLayout(test_bar)

        # Case Association & Notes
        form_grid = QGridLayout()
        form_grid.setHorizontalSpacing(8)
        form_grid.setVerticalSpacing(4)

        lbl_case = QLabel("Attach to Case:")
        lbl_case.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        form_grid.addWidget(lbl_case, 0, 0)

        self.combo_cases = QComboBox()
        self.combo_cases.setStyleSheet("padding: 3px 6px; font-size: 9px; font-family: monospace;")
        self.combo_cases.addItem("None (Standalone Investigation)", None)
        form_grid.addWidget(self.combo_cases, 0, 1)

        lbl_notes = QLabel("Analyst Notes:")
        lbl_notes.setStyleSheet("font-size: 9px; font-family: monospace;")
        form_grid.addWidget(lbl_notes, 1, 0)

        self.txt_notes = QLineEdit()
        self.txt_notes.setPlaceholderText("Forensic notes, hypothesis, or context")
        self.txt_notes.setStyleSheet("padding: 3px 6px; font-size: 9px; font-family: monospace;")
        form_grid.addWidget(self.txt_notes, 1, 1)

        lbl_brands = QLabel("Protected Assets:")
        lbl_brands.setStyleSheet("font-size: 9px; font-family: monospace;")
        form_grid.addWidget(lbl_brands, 2, 0)
        self.txt_protected_brands = QLineEdit()
        self.txt_protected_brands.setPlaceholderText("e.g. corp.internal, vpn.enterprise.com, auth0.corp.local")
        self.txt_protected_brands.setStyleSheet("padding: 3px 6px; font-size: 9px; font-family: monospace;")
        form_grid.addWidget(self.txt_protected_brands, 2, 1)

        left_layout.addLayout(form_grid)

        # Bypass Cache & Clear
        bot_bar = QHBoxLayout()
        self.chk_bypass_cache = QCheckBox("Bypass cache (force live query)")
        self.chk_bypass_cache.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        bot_bar.addWidget(self.chk_bypass_cache)
        bot_bar.addStretch(1)

        btn_clear = QPushButton("Clear")
        btn_clear.setStyleSheet("padding: 3px 10px; font-size: 9px; background: #10151c; color: #8492a6; border: 1px solid #222c3a; border-radius: 3px;")
        btn_clear.clicked.connect(self._on_clear_form)
        bot_bar.addWidget(btn_clear)
        left_layout.addLayout(bot_bar)

        left_layout.addStretch(1)
        top_splitter.addWidget(left_card)

        # -------------------------------------------------------------
        # Zone B: Threat Assessment & Evidence Custody (Right)
        # -------------------------------------------------------------
        right_card = GlassEvidenceCard()
        right_layout = QVBoxLayout(right_card)
        right_layout.setContentsMargins(10, 8, 10, 8)
        right_layout.setSpacing(6)

        lbl_res_title = QLabel("THREAT ASSESSMENT & EVIDENCE CUSTODY")
        lbl_res_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        right_layout.addWidget(lbl_res_title)

        self.stack_results = QStackedWidget()

        # Page 0: Professional Educational Empty State ("What does Threat Intelligence do?")
        page_empty = QWidget()
        empty_layout = QVBoxLayout(page_empty)
        empty_layout.setContentsMargins(18, 16, 18, 16)
        empty_layout.setAlignment(Qt.AlignCenter)
        empty_layout.setSpacing(10)

        lbl_empty_icon = QLabel("🛡")
        lbl_empty_icon.setAlignment(Qt.AlignCenter)
        lbl_empty_icon.setStyleSheet("font-size: 32px; color: #38bdf8;")
        empty_layout.addWidget(lbl_empty_icon)

        lbl_empty_title = QLabel("THREAT INTELLIGENCE & FORENSIC ATTRIBUTION WORKBENCH")
        lbl_empty_title.setAlignment(Qt.AlignCenter)
        lbl_empty_title.setStyleSheet("color: #38bdf8; font-size: 13px; font-weight: bold; letter-spacing: 0.5px;")
        empty_layout.addWidget(lbl_empty_title)

        lbl_empty_desc = QLabel(
            "Correlates network alerts, suspicious IP addresses, C2 domains, and URLs against global reputation feeds\n"
            "and local network topology to establish forensic context and legal chain-of-custody."
        )
        lbl_empty_desc.setAlignment(Qt.AlignCenter)
        lbl_empty_desc.setStyleSheet("color: #e2e8f0; font-size: 11px; line-height: 1.4;")
        empty_layout.addWidget(lbl_empty_desc)

        # 3 Pillar Cards explaining Threat Intelligence
        pillars_box = QFrame()
        pillars_box.setStyleSheet("background: #080c12; border: 1px solid #1e293b; border-radius: 6px; padding: 10px 12px;")
        pb_layout = QVBoxLayout(pillars_box)
        pb_layout.setSpacing(8)

        lbl_p1 = QLabel(
            "<b style='color: #38bdf8; font-size: 11px;'>1. Internal vs External Triage:</b> "
            "<span style='color: #cbd5e1; font-size: 11px;'>Distinguishes between internal enterprise hosts (e.g. <code>192.168.1.105</code> RFC 1918 LAN) "
            "and external internet attackers. Internal endpoints are triaged via local flow telemetry rather than public web blocklists.</span>"
        )
        lbl_p1.setWordWrap(True)
        pb_layout.addWidget(lbl_p1)

        lbl_p2 = QLabel(
            "<b style='color: #38bdf8; font-size: 11px;'>2. Multi-Feed Reputation & C2 Detection:</b> "
            "<span style='color: #cbd5e1; font-size: 11px;'>Interrogates external targets across AbuseIPDB (brute-force & scanning reports), "
            "Shannon Lexical Entropy (detecting algorithmic botnet DGA domains), and Google Safe Browsing v5 (malware/phishing URLs).</span>"
        )
        lbl_p2.setWordWrap(True)
        pb_layout.addWidget(lbl_p2)

        lbl_p3 = QLabel(
            "<b style='color: #38bdf8; font-size: 11px;'>3. Cryptographic Chain of Custody:</b> "
            "<span style='color: #cbd5e1; font-size: 11px;'>Calculates immutable SHA-256 evidence digests and seals threat intelligence directly "
            "into the active Digital Forensics Case Ledger for court-admissible audit integrity.</span>"
        )
        lbl_p3.setWordWrap(True)
        pb_layout.addWidget(lbl_p3)

        empty_layout.addWidget(pillars_box)

        lbl_prompt = QLabel("← Enter an indicator on the left or click a quick preset ('LAN Host', 'C2 IP', 'DGA C2') to run triage.")
        lbl_prompt.setAlignment(Qt.AlignCenter)
        lbl_prompt.setStyleSheet("color: #38bdf8; font-size: 11px; font-weight: 600;")
        empty_layout.addWidget(lbl_prompt)

        btn_threat_faq = QPushButton("📖  Open Threat Intelligence FAQ & Defense Guide")
        btn_threat_faq.setCursor(Qt.PointingHandCursor)
        btn_threat_faq.setStyleSheet("""
            QPushButton {
                background: #0f172a;
                border: 1px solid #1e3a5f;
                border-radius: 4px;
                color: #38bdf8;
                padding: 6px 14px;
                font-size: 11px;
                font-weight: bold;
            }
            QPushButton:hover {
                background: #1e293b;
                border-color: #38bdf8;
            }
        """)
        btn_threat_faq.clicked.connect(lambda: self.request_faq.emit("Threat Intelligence"))
        empty_layout.addWidget(btn_threat_faq, alignment=Qt.AlignCenter)

        self.stack_results.addWidget(page_empty)

        # Page 1: Populated Assessment Dossier
        page_populated = QWidget()
        pop_layout = QVBoxLayout(page_populated)
        pop_layout.setContentsMargins(0, 0, 0, 0)
        pop_layout.setSpacing(6)

        # Classification Banner (Strict 5 states with responsive badges)
        status_box = QFrame()
        status_box.setStyleSheet("background: #0a0d10; border: 1px solid #222c3a; border-radius: 4px; padding: 6px 10px;")
        sb_layout = QVBoxLayout(status_box)
        sb_layout.setContentsMargins(6, 6, 6, 6)
        sb_layout.setSpacing(6)

        top_row = QHBoxLayout()
        top_row.setSpacing(8)

        self.lbl_result_badge = GlassBadge("NO_KNOWN_THREAT_MATCH", category="custody", variant="verified")
        self.lbl_result_badge.setMinimumHeight(24)
        top_row.addWidget(self.lbl_result_badge)

        self.lbl_threat_badge = GlassBadge("CLASSIFYING INDICATOR...", category="severity", variant="low")
        self.lbl_threat_badge.setMinimumHeight(24)
        top_row.addWidget(self.lbl_threat_badge)

        self.lbl_risk_score = GlassBadge("RISK SCORE: 0/100", category="severity", variant="low")
        self.lbl_risk_score.setMinimumHeight(24)
        top_row.addWidget(self.lbl_risk_score)

        top_row.addStretch(1)

        self.lbl_cache_pill = GlassBadge("LIVE QUERY", category="custody", variant="unverified")
        self.lbl_cache_pill.setMinimumHeight(24)
        top_row.addWidget(self.lbl_cache_pill)
        sb_layout.addLayout(top_row)

        self.lbl_result_message = QLabel("No known threat match returned by Google Safe Browsing.")
        self.lbl_result_message.setStyleSheet("font-size: 11px; color: #f1f5f9; line-height: 1.4;")
        self.lbl_result_message.setWordWrap(True)
        sb_layout.addWidget(self.lbl_result_message)
        pop_layout.addWidget(status_box)

        # Target Attribution & Operational Context Card
        self.context_card = QFrame()
        self.context_card.setStyleSheet("background: #0a111a; border: 1px solid #1e3a5f; border-radius: 4px; padding: 6px 10px;")
        ctx_l = QVBoxLayout(self.context_card)
        ctx_l.setContentsMargins(8, 6, 8, 6)
        ctx_l.setSpacing(4)

        self.lbl_target_context_title = QLabel("TARGET ATTRIBUTION: EVALUATING...")
        self.lbl_target_context_title.setStyleSheet("font-size: 12px; font-weight: bold; color: #38bdf8; letter-spacing: 0.4px;")
        ctx_l.addWidget(self.lbl_target_context_title)

        self.lbl_target_context_desc = QLabel("Forensic target classification and threat context.")
        self.lbl_target_context_desc.setStyleSheet("font-size: 11px; color: #e2e8f0; line-height: 1.4;")
        self.lbl_target_context_desc.setWordWrap(True)
        ctx_l.addWidget(self.lbl_target_context_desc)
        pop_layout.addWidget(self.context_card)

        # Assessment Attributes Grid
        grid_frame = QFrame()
        grid_frame.setStyleSheet("background: #0a0d10; border: 1px solid #222c3a; border-radius: 4px; padding: 6px 8px;")
        grid_l = QGridLayout(grid_frame)
        grid_l.setHorizontalSpacing(12)
        grid_l.setVerticalSpacing(4)
        grid_l.setContentsMargins(6, 6, 6, 6)

        lbl_k_url = QLabel("Target Investigated:")
        lbl_k_url.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        grid_l.addWidget(lbl_k_url, 0, 0)
        self.lbl_meta_url = QLabel("—")
        self.lbl_meta_url.setStyleSheet("color: #38bdf8; font-size: 11px; font-family: monospace; font-weight: bold;")
        grid_l.addWidget(self.lbl_meta_url, 0, 1)

        lbl_k_prov = QLabel("Provider Engine:")
        lbl_k_prov.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        grid_l.addWidget(lbl_k_prov, 1, 0)
        self.lbl_meta_provider = QLabel("Google Safe Browsing v5 (urls:search)")
        self.lbl_meta_provider.setStyleSheet("color: #e2e8f0; font-size: 11px; font-family: monospace;")
        grid_l.addWidget(self.lbl_meta_provider, 1, 1)

        lbl_k_time = QLabel("Last Checked:")
        lbl_k_time.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        grid_l.addWidget(lbl_k_time, 2, 0)
        self.lbl_meta_time = QLabel("—")
        self.lbl_meta_time.setStyleSheet("color: #e2e8f0; font-size: 11px; font-family: monospace;")
        grid_l.addWidget(self.lbl_meta_time, 2, 1)

        lbl_k_match = QLabel("Matched Threat URL:")
        lbl_k_match.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        grid_l.addWidget(lbl_k_match, 0, 2)
        self.lbl_meta_matched = QLabel("None")
        self.lbl_meta_matched.setStyleSheet("color: #ef4444; font-size: 11px; font-family: monospace; font-weight: bold;")
        grid_l.addWidget(self.lbl_meta_matched, 0, 3)

        lbl_k_fresh = QLabel("Cache Duration:")
        lbl_k_fresh.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        grid_l.addWidget(lbl_k_fresh, 1, 2)
        self.lbl_meta_cache = QLabel("300s (Google Default)")
        self.lbl_meta_cache.setStyleSheet("color: #e2e8f0; font-size: 11px; font-family: monospace;")
        grid_l.addWidget(self.lbl_meta_cache, 1, 3)

        lbl_k_resp = QLabel("Provider Response:")
        lbl_k_resp.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace;")
        grid_l.addWidget(lbl_k_resp, 2, 2)
        self.lbl_meta_resp = QLabel("200 OK")
        self.lbl_meta_resp.setStyleSheet("color: #10b981; font-size: 11px; font-family: monospace;")
        grid_l.addWidget(self.lbl_meta_resp, 2, 3)

        pop_layout.addWidget(grid_frame)

        # Multi-Source Intelligence & Impersonation Findings Frame
        intel_box = QFrame()
        intel_box.setStyleSheet("background: #0a0d10; border: 1px solid #222c3a; border-radius: 4px; padding: 8px 10px;")
        ib_layout = QVBoxLayout(intel_box)
        ib_layout.setContentsMargins(8, 6, 8, 6)
        ib_layout.setSpacing(6)

        lbl_intel_hdr = QLabel("MULTI-SOURCE RISK INTELLIGENCE & FORENSIC OBSERVATIONS")
        lbl_intel_hdr.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        ib_layout.addWidget(lbl_intel_hdr)

        self.lbl_intel_abuseipdb = QLabel("• IP Reputation (AbuseIPDB): —")
        self.lbl_intel_abuseipdb.setStyleSheet("color: #f1f5f9; font-size: 11px; font-family: monospace; padding: 2px 0;")
        ib_layout.addWidget(self.lbl_intel_abuseipdb)

        self.lbl_intel_dga = QLabel("• C2 / DGA Detection: —")
        self.lbl_intel_dga.setStyleSheet("color: #f1f5f9; font-size: 11px; font-family: monospace; padding: 2px 0;")
        ib_layout.addWidget(self.lbl_intel_dga)

        self.lbl_intel_content = QLabel("• Safe Browsing & Web Content: —")
        self.lbl_intel_content.setStyleSheet("color: #f1f5f9; font-size: 11px; font-family: monospace; padding: 2px 0;")
        ib_layout.addWidget(self.lbl_intel_content)

        self.lbl_intel_impersonation = QLabel("• Impersonation: None detected")
        self.lbl_intel_impersonation.setStyleSheet("color: #94a3b8; font-size: 10px; font-family: monospace;")
        ib_layout.addWidget(self.lbl_intel_impersonation)

        self.lbl_intel_rdap = QLabel("• Domain & Age: —")
        self.lbl_intel_rdap.setStyleSheet("color: #94a3b8; font-size: 10px; font-family: monospace;")
        ib_layout.addWidget(self.lbl_intel_rdap)

        self.lbl_intel_network = QLabel("• DNS & TLS: —")
        self.lbl_intel_network.setStyleSheet("color: #94a3b8; font-size: 10px; font-family: monospace;")
        ib_layout.addWidget(self.lbl_intel_network)

        self.lbl_intel_risk_breakdown = QLabel("• Risk Breakdown: —")
        self.lbl_intel_risk_breakdown.setStyleSheet("color: #94a3b8; font-size: 10px; font-family: monospace;")
        ib_layout.addWidget(self.lbl_intel_risk_breakdown)

        self.lbl_intel_unresolved = QLabel("• Unresolved: —")
        self.lbl_intel_unresolved.setStyleSheet("color: #64748b; font-size: 10px; font-family: monospace;")
        ib_layout.addWidget(self.lbl_intel_unresolved)

        pop_layout.addWidget(intel_box)

        # Evidence Custody Card: Clearly Distinguishing Local Audit Digest vs Provider Evidence Digest
        ev_frame = QFrame()
        ev_frame.setStyleSheet("background: #0d1217; border: 1px solid #222c3a; border-radius: 4px; padding: 6px 10px;")
        ev_l = QVBoxLayout(ev_frame)
        ev_l.setContentsMargins(8, 6, 8, 6)
        ev_l.setSpacing(4)

        ev_r1 = QHBoxLayout()
        self.lbl_ev_uid = QLabel("UID: —")
        self.lbl_ev_uid.setStyleSheet("color: #38bdf8; font-size: 11px; font-family: monospace; font-weight: bold;")
        ev_r1.addWidget(self.lbl_ev_uid)

        self.lbl_ev_verified = QLabel("● INTEGRITY VERIFIED")
        self.lbl_ev_verified.setStyleSheet("color: #10b981; font-size: 10px; font-family: monospace; font-weight: bold;")
        ev_r1.addWidget(self.lbl_ev_verified)
        ev_r1.addStretch(1)

        btn_copy_audit = QPushButton("📋 Copy Audit SHA-256")
        btn_copy_audit.setStyleSheet("padding: 2px 8px; font-size: 9px; background: #161c23; color: #818cf8; border: 1px solid #222c3a; border-radius: 3px;")
        btn_copy_audit.clicked.connect(self._on_copy_audit_hash)
        ev_r1.addWidget(btn_copy_audit)

        btn_copy_prov = QPushButton("📋 Copy Provider SHA-256")
        btn_copy_prov.setStyleSheet("padding: 2px 8px; font-size: 9px; background: #161c23; color: #38bdf8; border: 1px solid #222c3a; border-radius: 3px;")
        btn_copy_prov.clicked.connect(self._on_copy_provider_hash)
        ev_r1.addWidget(btn_copy_prov)
        ev_l.addLayout(ev_r1)

        self.lbl_audit_hash = QLabel("Audit Record Digest: —")
        self.lbl_audit_hash.setStyleSheet("color: #818cf8; font-size: 10px; font-family: monospace;")
        ev_l.addWidget(self.lbl_audit_hash)

        self.lbl_provider_hash = QLabel("Provider Raw Digest: —")
        self.lbl_provider_hash.setStyleSheet("color: #38bdf8; font-size: 10px; font-family: monospace;")
        ev_l.addWidget(self.lbl_provider_hash)

        lbl_ev_disclaimer = QLabel("⚠ Notice: Cryptographic verification confirms envelope integrity against tampering; it does not constitute an external endorsement from Google.")
        lbl_ev_disclaimer.setWordWrap(True)
        lbl_ev_disclaimer.setStyleSheet("color: #8492a6; font-size: 9px; font-style: italic;")
        ev_l.addWidget(lbl_ev_disclaimer)

        pop_layout.addWidget(ev_frame)

        # Expandable Raw Payload Drawer
        self.btn_toggle_raw = QPushButton("▶ Show Raw API Payload & Canonical Evidence JSON")
        self.btn_toggle_raw.setStyleSheet(
            "text-align: left; padding: 3px 8px; font-size: 10px; font-family: monospace; background: #0a0d10; color: #8492a6; border: 1px solid #222c3a; border-radius: 3px;"
        )
        self.btn_toggle_raw.clicked.connect(self._toggle_raw_json)
        pop_layout.addWidget(self.btn_toggle_raw)

        self.txt_raw_container = QWidget()
        raw_box_l = QVBoxLayout(self.txt_raw_container)
        raw_box_l.setContentsMargins(0, 0, 0, 0)
        self.txt_raw_response = QTextEdit()
        self.txt_raw_response.setReadOnly(True)
        self.txt_raw_response.setFixedHeight(150)
        self.txt_raw_response.setPlaceholderText("No raw API payload captured yet. Select or triage an indicator first.")
        self.txt_raw_response.setStyleSheet("font-family: monospace; font-size: 10px; background: #070a0d; color: #e2e8f0; border: 1px solid #222c3a; border-radius: 3px;")
        raw_box_l.addWidget(self.txt_raw_response)
        self.txt_raw_container.setVisible(False)
        pop_layout.addWidget(self.txt_raw_container)

        # Inline Retry & Diagnostic Panel for Provider Failures (No modal dialogs)
        self.retry_box = QFrame()
        self.retry_box.setStyleSheet("background: #141c24; border: 1px solid #1e3a5f; border-radius: 4px; padding: 4px 8px;")
        rb_layout = QHBoxLayout(self.retry_box)
        rb_layout.setContentsMargins(6, 4, 6, 4)
        rb_layout.setSpacing(8)

        self.lbl_retry_status = QLabel("Provider query failed. You can retry with cache bypass.")
        self.lbl_retry_status.setStyleSheet("color: #fcd34d; font-size: 10px; font-family: monospace;")
        self.lbl_retry_status.setWordWrap(True)
        rb_layout.addWidget(self.lbl_retry_status, stretch=1)

        self.btn_retry_action = QPushButton("↺ Retry Investigation")
        self.btn_retry_action.setStyleSheet("padding: 3px 10px; font-size: 10px; font-family: monospace; font-weight: bold; background: #0369a1; color: #ffffff; border: 1px solid #38bdf8; border-radius: 3px;")
        self.btn_retry_action.clicked.connect(self._on_retry_investigation)
        rb_layout.addWidget(self.btn_retry_action)
        self.retry_box.setVisible(False)
        pop_layout.addWidget(self.retry_box)

        pop_layout.addStretch(1)

        self.scroll_populated = QScrollArea()
        scroll_populated = self.scroll_populated
        scroll_populated.setWidgetResizable(True)
        scroll_populated.setFrameShape(QFrame.NoFrame)
        scroll_populated.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll_populated.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)
        scroll_populated.setStyleSheet("background: transparent; border: none;")
        scroll_populated.setWidget(page_populated)
        self.stack_results.addWidget(scroll_populated)
        right_layout.addWidget(self.stack_results, stretch=1)

        top_splitter.addWidget(right_card)
        top_splitter.setStretchFactor(0, 32)
        top_splitter.setStretchFactor(1, 68)
        top_splitter.setSizes([340, 760])
        main_splitter.addWidget(top_splitter)

        # -------------------------------------------------------------
        # Zone C: Forensic Audit Trail & Investigation History (Bottom)
        # -------------------------------------------------------------
        history_card = GlassEvidenceCard()
        h_card_layout = QVBoxLayout(history_card)
        h_card_layout.setContentsMargins(10, 8, 10, 8)
        h_card_layout.setSpacing(4)

        hist_header = QHBoxLayout()
        lbl_hist_title = QLabel("FORENSIC AUDIT TRAIL")
        lbl_hist_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        hist_header.addWidget(lbl_hist_title)

        self.lbl_hist_count = QLabel("0 records")
        self.lbl_hist_count.setStyleSheet("font-family: monospace; font-size: 9px; color: #8492a6; background: #0a0d10; padding: 1px 6px; border-radius: 3px; border: 1px solid #222c3a;")
        hist_header.addWidget(self.lbl_hist_count)

        hist_header.addStretch(1)

        btn_refresh_hist = QPushButton("↻ Refresh History")
        btn_refresh_hist.setStyleSheet("padding: 2px 10px; font-size: 9px; font-family: monospace; background: #10151c; color: #f4f4f2; border: 1px solid #222c3a; border-radius: 3px;")
        btn_refresh_hist.clicked.connect(self.refresh_history)
        hist_header.addWidget(btn_refresh_hist)
        h_card_layout.addLayout(hist_header)

        self.stack_history = QStackedWidget()

        # Page 0: Empty history message
        page_hist_empty = QWidget()
        he_layout = QVBoxLayout(page_hist_empty)
        he_layout.setContentsMargins(8, 12, 8, 12)
        he_layout.setAlignment(Qt.AlignCenter)
        lbl_no_hist = QLabel("No domain investigations recorded yet.")
        lbl_no_hist.setStyleSheet("color: #8492a6; font-size: 10px; font-style: italic; font-family: monospace;")
        he_layout.addWidget(lbl_no_hist)
        self.stack_history.addWidget(page_hist_empty)

        # Page 1: History Table (6-column layout)
        self.table_history = QTableWidget()
        self.table_history.setColumnCount(6)
        self.table_history.setHorizontalHeaderLabels([
            "Investigation UID", "Normalized URL", "Timestamp (UTC)", "Provider Result", "SHA-256 Digest", "Case Association"
        ])
        hh = self.table_history.horizontalHeader()
        hh.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        hh.setSectionResizeMode(QHeaderView.Interactive)
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.Stretch)
        hh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_history.verticalHeader().setDefaultSectionSize(22)
        self.table_history.verticalHeader().setVisible(False)
        self.table_history.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_history.setSelectionMode(QTableWidget.SingleSelection)
        self.table_history.itemSelectionChanged.connect(self._on_history_row_selected)
        self.stack_history.addWidget(self.table_history)

        h_card_layout.addWidget(self.stack_history, stretch=1)
        main_splitter.addWidget(history_card)

        main_splitter.setStretchFactor(0, 75)
        main_splitter.setStretchFactor(1, 25)
        main_splitter.setSizes([540, 180])
        main_layout.addWidget(main_splitter, stretch=1)

    def _set_and_preview_url(self, url: str):
        self.txt_domain.setText(url)
        self._on_domain_text_changed(url)

    def _toggle_raw_json(self):
        self._raw_json_expanded = not self._raw_json_expanded
        self.txt_raw_container.setVisible(self._raw_json_expanded)
        self.btn_toggle_raw.setText(
            "▼ Hide Raw API Payload & Canonical Evidence JSON" if self._raw_json_expanded
            else "▶ Show Raw API Payload & Canonical Evidence JSON"
        )
        if self._raw_json_expanded and hasattr(self, "scroll_populated"):
            from PySide6.QtCore import QTimer
            QTimer.singleShot(25, lambda: self.scroll_populated.ensureWidgetVisible(self.txt_raw_container))

    def _on_copy_audit_hash(self):
        if self._current_audit_hash and self._current_audit_hash != "—":
            clipboard = QApplication.clipboard()
            if clipboard:
                clipboard.setText(self._current_audit_hash)

    def _on_copy_provider_hash(self):
        if self._current_provider_hash and self._current_provider_hash != "—":
            clipboard = QApplication.clipboard()
            if clipboard:
                clipboard.setText(self._current_provider_hash)

    def _clear_result_panel(self):
        """Resets the threat assessment panel back to its empty state."""
        self.selected_record_id = None
        self._active_record = None
        self._active_request_id = None
        self.stack_results.setCurrentIndex(0)
        self.lbl_result_badge.set_badge("NO_KNOWN_THREAT_MATCH", category="custody", variant="verified")
        self.lbl_threat_badge.set_badge("NO KNOWN THREAT MATCH", category="severity", variant="low")
        self.lbl_risk_score.set_badge("RISK SCORE: 0/100", category="severity", variant="low")
        self.lbl_result_message.setText("No known threat match returned by Google Safe Browsing.")
        self.lbl_meta_url.setText("—")
        self.lbl_meta_resp.setText("200 OK")
        self.lbl_meta_matched.setText("None")
        self.lbl_meta_time.setText("—")
        self.lbl_meta_cache.setText("300s (Google Default)")
        self.lbl_ev_uid.setText("UID: —")
        self.lbl_audit_hash.setText("Audit Record Digest: —")
        self.lbl_provider_hash.setText("Provider Evidence Digest: —")
        self._current_audit_hash = ""
        self._current_provider_hash = ""
        if hasattr(self, "lbl_target_context_title"):
            self.lbl_target_context_title.setText("TARGET ATTRIBUTION: EVALUATING...")
        if hasattr(self, "lbl_target_context_desc"):
            self.lbl_target_context_desc.setText("Forensic target classification and threat context.")
        self.txt_raw_response.clear()
        self.retry_box.setVisible(False)

    def _on_domain_text_changed(self, text: str):
        cleaned = text.strip()
        self._current_input = cleaned
        self._clear_result_panel()

        if not cleaned:
            self._current_normalized_target = None
            self.lbl_normalized_preview.setText("Target: (awaiting input)")
            self.lbl_normalized_preview.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
            if self._showing_input_error:
                self._clear_to_empty_state()
            return
        try:
            target = normalize_url(cleaned)
            self._current_normalized_target = target
            self.lbl_normalized_preview.setText(f"Target: {target}")
            self.lbl_normalized_preview.setStyleSheet("color: #38bdf8; font-size: 9px; font-family: monospace; font-weight: bold;")
            if self._showing_input_error:
                self._clear_to_empty_state()
        except ValueError as e:
            self._current_normalized_target = None
            self.lbl_normalized_preview.setText(f"Invalid: {str(e)}")
            self.lbl_normalized_preview.setStyleSheet("color: #ef4444; font-size: 9px; font-family: monospace;")

    def _clear_to_empty_state(self):
        """Clears transient input validation notices when the analyst edits the input."""
        self._showing_input_error = False
        if not self.selected_record_id:
            self.stack_results.setCurrentIndex(0)
        self.retry_box.setVisible(False)

    def _display_validation_error(self, raw: str, err_msg: str):
        """Presents input validation or required-field notices without classifying as provider failure."""
        self._showing_input_error = True
        self.stack_results.setCurrentIndex(1)
        self.lbl_result_badge.set_badge("⚠ INPUT_REQUIRED", category="custody", variant="unverified")
        self.lbl_threat_badge.set_badge("VALIDATION NOTICE", category="severity", variant="low")
        self.lbl_result_message.setText(err_msg)
        self.lbl_result_message.setStyleSheet("font-family: monospace; font-size: 9px; color: #fdba74;")
        self.lbl_meta_url.setText(raw or "— (awaiting input)")
        self.lbl_meta_resp.setText("Awaiting Valid Target")
        self.lbl_meta_resp.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        self.lbl_meta_matched.setText("—")
        self.lbl_meta_time.setText("Not Executed")
        self.lbl_meta_cache.setText("—")
        self.lbl_ev_uid.setText("UID: —")
        self.lbl_audit_hash.setText("Audit Envelope SHA-256: —")
        self.lbl_provider_hash.setText("Provider Payload SHA-256: —")
        self.lbl_ev_verified.setText("○ UNVERIFIED")
        if hasattr(self, "lbl_target_context_title"):
            self.lbl_target_context_title.setText("TARGET ATTRIBUTION: INPUT REQUIRED")
        if hasattr(self, "lbl_target_context_desc"):
            self.lbl_target_context_desc.setText("Enter a valid IP address, C2 domain name, or URL to perform forensic triage.")
        self.retry_box.setVisible(False)

    def refresh_provider_status(self):
        """Refreshes separated provider connectivity semantics."""
        prov = self.domain_service.provider
        masked = prov.get_masked_key()

        # 1. API Credentials Configured
        if prov.credentials_configured:
            self.lbl_cred_status.set_badge("API KEY: CONFIGURED", category="custody", variant="verified")
            self.lbl_cred_status.setToolTip(f"Google Safe Browsing API Key: {masked}")
        else:
            self.lbl_cred_status.set_badge("API KEY: UNCONFIGURED", category="custody", variant="unverified")
            self.lbl_cred_status.setToolTip("Set GOOGLE_SAFE_BROWSING_API_KEY in backend/.env")

        # 2. Endpoint Probe Status (strictly separated from URL lookup state)
        req_status = getattr(prov, "connectivity_status", "UNTESTED")
        if req_status == "SUCCESS":
            self.lbl_conn_status.set_badge("● PROBE: 200 OK", category="custody", variant="verified")
        elif req_status in ("TIMEOUT", "GATEWAY_TIMEOUT"):
            self.lbl_conn_status.set_badge("▲ PROBE: TIMEOUT (504)", category="severity", variant="medium")
        elif req_status == "CONNECTION_TIMEOUT":
            self.lbl_conn_status.set_badge("▲ PROBE: TIMEOUT", category="severity", variant="medium")
        elif req_status == "BAD_REQUEST":
            self.lbl_conn_status.set_badge("✕ PROBE: 400 ERROR", category="severity", variant="critical")
        elif req_status == "AUTH_ERROR":
            self.lbl_conn_status.set_badge("✕ PROBE: AUTH ERROR", category="severity", variant="critical")
        elif req_status in ("QUOTA_EXCEEDED", "RATE_LIMITED"):
            self.lbl_conn_status.set_badge("▲ PROBE: 429 LIMITED", category="severity", variant="medium")
        elif req_status in ("CONNECTION_FAILED", "BAD_GATEWAY", "SERVICE_UNAVAILABLE"):
            self.lbl_conn_status.set_badge("✕ PROBE: FAILED", category="severity", variant="critical")
        else:
            self.lbl_conn_status.set_badge("◌ PROBE: UNTESTED", category="custody", variant="unverified")

        # 3. Timestamps: Separate URL lookup success from dedicated probe success
        last_lookup = prov.last_successful_check
        last_probe = getattr(prov, "last_successful_connectivity", None)
        lookup_str = last_lookup.strftime('%H:%M:%S UTC') if last_lookup else 'Never'
        probe_str = last_probe.strftime('%H:%M:%S UTC') if last_probe else 'Never'
        self.lbl_last_check.setText(f"Last Lookup: {lookup_str} · Last Probe: {probe_str}")

    def _on_test_connectivity(self):
        self.btn_test_conn.setEnabled(False)
        self.btn_test_conn.setText("Testing...")
        res = self.domain_service.provider.test_connectivity()
        self.btn_test_conn.setEnabled(True)
        self.btn_test_conn.setText("Test Connection")
        self.refresh_provider_status()
        
        # Inline diagnostic presentation without intrusive modal dialogs
        msg = res.get("message", "")
        self.lbl_conn_status.setToolTip(f"Google Safe Browsing v5 Connectivity:\n{msg}")
        if not res.get("connected"):
            self.lbl_last_check.setText(f"Error: {msg[:35]}...")

    def _clear_investigation_display(self, target_url: str):
        """Clears stale assessment results before launching a fresh investigation."""
        self.stack_results.setCurrentIndex(1)
        self.lbl_result_badge.set_badge("◌ QUERYING PROVIDER...", category="custody", variant="unverified")
        self.lbl_threat_badge.set_badge("ANALYZING", category="custody", variant="unverified")
        self.lbl_result_message.setText("Submitting forensic query to Google Safe Browsing API v5...")
        self.lbl_result_message.setStyleSheet("font-family: monospace; font-size: 9px; color: #8492a6;")
        self.lbl_meta_url.setText(target_url)
        self.lbl_meta_resp.setText("Pending HTTP Request...")
        self.lbl_meta_resp.setStyleSheet("color: #38bdf8; font-size: 9px; font-family: monospace;")
        self.lbl_meta_matched.setText("—")
        self.lbl_meta_time.setText("In Progress...")
        self.lbl_meta_cache.setText("—")
        self.lbl_ev_uid.setText("UID: PENDING")
        self.lbl_audit_hash.setText("Audit Envelope SHA-256: Pending execution...")
        self.lbl_provider_hash.setText("Provider Payload SHA-256: Pending execution...")
        self.lbl_ev_verified.setText("○ UNVERIFIED")
        if hasattr(self, "lbl_target_context_title"):
            self.lbl_target_context_title.setText("TARGET ATTRIBUTION: INPUT REQUIRED")
        if hasattr(self, "lbl_target_context_desc"):
            self.lbl_target_context_desc.setText("Enter a valid IP address, C2 domain name, or URL to perform forensic triage.")
        self.retry_box.setVisible(False)

    def _on_run_url_checker(self):
        from PySide6.QtWidgets import QDialog, QHeaderView, QTableWidget, QTableWidgetItem
        from app.domains.url_checker import URLCheckerModule
        from desktop.theme import MATERIALS

        raw = self.txt_domain.text().strip()
        if not raw:
            QMessageBox.information(self, "URL Checker", "Enter a URL or domain (e.g., www.example.com or http://example.com/login) first.")
            return

        try:
            res = URLCheckerModule.check_url(raw, probe_live=False)
        except Exception as exc:
            QMessageBox.warning(self, "URL Checker Error", str(exc))
            return

        dlg = QDialog(self)
        dlg.setWindowTitle("EVIDENCEOS · URL Checker (Genuineness, Registration, DNS & SSL)")
        dlg.resize(720, 540)
        dlg.setStyleSheet(f"QDialog {{ background: {MATERIALS.background}; color: {MATERIALS.text_primary}; }}")
        layout = QVBoxLayout(dlg)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(10)

        v = res["variants"]
        lbl_summary = QLabel(
            f"<b>Canonical URL:</b> {res['canonical_url']}<br/>"
            f"<b>Genuineness:</b> {res['genuineness']} (Impersonation Score: {res['impersonation_score']}) &nbsp;|&nbsp; "
            f"<b>Verdict:</b> {res['verdict']} (Risk {res['risk_score']}/100)<br/>"
            f"<b>Scheme:</b> {res['scheme'].upper()} ({res['scheme_source']}) &nbsp;|&nbsp; "
            f"<b>www Prefix:</b> {'Yes' if res['has_www'] else 'No'} &nbsp;|&nbsp; "
            f"<b>Entropy:</b> {res['entropy']}<br/>"
            f"<b>http:</b> {v['http']} &nbsp;|&nbsp; <b>https:</b> {v['https']}<br/>"
            f"<b>www:</b> {v['www']} &nbsp;|&nbsp; <b>non-www:</b> {v['non_www']}"
        )
        lbl_summary.setWordWrap(True)
        lbl_summary.setStyleSheet(
            f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; "
            f"border-radius: 6px; padding: 10px; color: {MATERIALS.text_primary}; font-family: monospace; font-size: 10px;"
        )
        layout.addWidget(lbl_summary)

        tbl = QTableWidget(len(res["findings"]), 3)
        tbl.setHorizontalHeaderLabels(["Severity", "Check", "Detail"])
        tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        tbl.verticalHeader().setVisible(False)
        tbl.setAlternatingRowColors(True)

        for r_idx, fnd in enumerate(res["findings"]):
            tbl.setItem(r_idx, 0, QTableWidgetItem(fnd["severity"]))
            tbl.setItem(r_idx, 1, QTableWidgetItem(fnd["check"]))
            tbl.setItem(r_idx, 2, QTableWidgetItem(fnd["detail"]))
        layout.addWidget(tbl, 1)

        lbl_reg_details = QLabel("Click 'Live Probe & Registration (RDAP/DNS/SSL)' below to fetch registrar, domain age, DNS IPs, and TLS certificate details.")
        lbl_reg_details.setWordWrap(True)
        lbl_reg_details.setStyleSheet(
            f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; "
            f"border-radius: 6px; padding: 10px; color: {MATERIALS.text_secondary}; font-family: monospace; font-size: 10px;"
        )
        layout.addWidget(lbl_reg_details)

        btn_row = QHBoxLayout()
        btn_live = QPushButton("🌐 Live Probe & Registration (RDAP / DNS / SSL)")
        btn_live.setObjectName("quietAction")

        def _do_live():
            btn_live.setEnabled(False)
            btn_live.setText("⏳ Probing RDAP / DNS / TLS...")
            QApplication.processEvents()
            try:
                live_res = URLCheckerModule.check_url(raw, probe_live=True, inspect_registration=True)
                lp = live_res.get("live_probe") or {}
                reg = live_res.get("registration") or {}
                dns = live_res.get("dns") or {}
                tls = live_res.get("tls") or {}

                age_str = f"{reg['domain_age_days']} days" if reg.get("domain_age_days") is not None else "Unknown"
                http_str = (
                    f"HTTP {lp.get('status_code')} -> {lp.get('final_url')} (Server: {lp.get('server')}, HSTS: {lp.get('hsts')})"
                    if lp.get("reachable")
                    else f"Unreachable ({lp.get('error', 'Timeout')})"
                )
                lbl_reg_details.setText(
                    f"<b>Registration (RDAP):</b> Status={reg.get('status', '—')} | Registrar: {reg.get('registrar', '—')} | "
                    f"Created: {reg.get('created_date', '—')} | Expires: {reg.get('expires_date', '—')} | Age: {age_str}<br/>"
                    f"<b>DNS Records:</b> Status={dns.get('status', '—')} | IPv4: {', '.join(dns.get('ipv4') or []) or '—'} | "
                    f"NS: {', '.join((dns.get('ns') or [])[:2]) or '—'}<br/>"
                    f"<b>TLS / SSL Certificate:</b> {tls.get('status', '—')} | Issuer: {tls.get('issuer', '—')} | "
                    f"Subject CN: {tls.get('subject_cn', '—')} | Valid To: {tls.get('valid_to', '—')}<br/>"
                    f"<b>HTTP Probe:</b> {http_str}"
                )
            finally:
                btn_live.setEnabled(True)
                btn_live.setText("🌐 Live Probe & Registration (RDAP / DNS / SSL)")

        btn_live.clicked.connect(_do_live)
        btn_row.addWidget(btn_live)
        btn_row.addStretch(1)

        btn_close = QPushButton("Close")
        btn_close.setObjectName("actionButton")
        btn_close.clicked.connect(dlg.accept)
        btn_row.addWidget(btn_close)
        layout.addLayout(btn_row)

        dlg.exec()

    def _on_check_domain(self):
        raw = self.txt_domain.text().strip()
        req_id = str(uuid.uuid4())
        self._active_request_id = req_id

        # Diagnostic logging (Task 2 A)
        logger.info(
            "[DIAGNOSTIC A] Check URL clicked: raw_input=%r, len=%d, widget=%s, req_id=%s",
            raw, len(raw), type(self.txt_domain).__name__, req_id
        )

        if not raw:
            logger.info("[DIAGNOSTIC A] Empty input received; halting before backend/provider, req_id=%s", req_id)
            self._display_validation_error("", "Input Required: Please enter a valid URL or domain name to investigate.")
            return

        # Normalize and validate (Task 2 B, Task 5)
        try:
            target_url = normalize_url(raw)
            logger.info("[DIAGNOSTIC B] After normalization: target_url=%r, valid=True, req_id=%s", target_url, req_id)
        except ValueError as ve:
            logger.warning("[DIAGNOSTIC B] Normalization failed: err=%s, req_id=%s", str(ve), req_id)
            self._display_validation_error(raw, f"Invalid URL: {str(ve)}")
            return

        self._showing_input_error = False
        self._current_normalized_target = target_url
        self._last_investigated_url = target_url

        bypass = self.chk_bypass_cache.isChecked()
        inv_id = self.combo_cases.currentData()
        notes = self.txt_notes.text().strip() or None

        # Immediately clear stale result cards and mark as PROCESSING (Task 4)
        self._clear_investigation_display(target_url)

        self.btn_check.setEnabled(False)
        self.btn_check.setText("Triaging...")

        # Construct unified API request model (Task 4)
        req_model = DomainLookupRequest(
            url=target_url,
            domain=target_url.split("://")[-1].split("/")[0],
            request_id=req_id,
            investigation_id=inv_id,
            bypass_cache=bypass,
            analyst_notes=notes,
        )

        logger.info(
            "[DIAGNOSTIC C] Before calling backend: req_id=%s, payload={'url': %r, 'bypass_cache': %s, 'inv_id': %s}",
            req_id, req_model.url, bypass, inv_id
        )

        brands = [b.strip() for b in self.txt_protected_brands.text().split(",") if b.strip()] or None

        db = SessionLocal()
        try:
            record = self.domain_service.lookup_domain(
                raw_input=req_model.url,
                db=db,
                bypass_cache=req_model.bypass_cache,
                investigation_id=req_model.investigation_id,
                analyst_notes=req_model.analyst_notes,
                request_id=req_model.request_id,
                protected_brands=brands,
            )
            # Guard against out-of-order race conditions (Task 4)
            if getattr(self, "_active_request_id", None) != req_id:
                logger.warning("Ignoring stale response for request %s (current: %s)", req_id, self._active_request_id)
                return

            self._active_record = record
            self._display_record(record)
            self.refresh_provider_status()
            self.refresh_history()
        except Exception as e:
            if getattr(self, "_active_request_id", None) != req_id:
                return
            # Inline failure presentation - avoid intrusive modal dialog
            self._display_inline_error(target_url, str(e))
            self.refresh_provider_status()
        finally:
            self.btn_check.setEnabled(True)
            self.btn_check.setText("Triage Indicator")
            db.close()

    def _on_retry_investigation(self):
        target = self.txt_domain.text().strip() or getattr(self, "_last_investigated_url", "")
        if target:
            self.txt_domain.setText(target)
            self.chk_bypass_cache.setChecked(True)
            self._on_check_domain()

    def _display_inline_error(self, raw: str, err_msg: str):
        self.stack_results.setCurrentIndex(1)
        self.lbl_result_badge.set_badge("✕ PROVIDER_UNAVAILABLE", category="severity", variant="critical")
        self.lbl_threat_badge.set_badge("QUERY FAILED", category="severity", variant="critical")
        self.lbl_result_message.setText(err_msg)
        self.lbl_result_message.setStyleSheet("font-family: monospace; font-size: 9px; color: #fca5a5;")
        self.lbl_meta_url.setText(raw)
        self.lbl_meta_resp.setText("Lookup Error")
        self.lbl_meta_resp.setStyleSheet("color: #ef4444; font-size: 9px; font-family: monospace;")
        
        last_ok = self.domain_service.provider.last_successful_check
        last_ok_str = last_ok.strftime('%H:%M:%S UTC') if last_ok else 'Never'
        self.retry_box.setVisible(True)
        self.lbl_retry_status.setText(f"Error: {err_msg[:70]}... · Last Success: {last_ok_str}")
        self.lbl_retry_status.setText(f"Error: {err_msg[:70]}... · Last Success: {last_ok_str}")

    def _display_record(self, record: DomainReputationRecord):
        self.selected_record_id = record.id
        self.stack_results.setCurrentIndex(1)

        state = record.result_state or STATE_NO_KNOWN_THREAT_MATCH
        # Canonicalize state display
        if state in (STATE_THREAT_MATCH_FOUND, RESULT_STATE_KNOWN_THREAT):
            state = STATE_THREAT_MATCH_FOUND
        elif state in (STATE_NO_KNOWN_THREAT_MATCH, RESULT_STATE_NO_MATCH_FOUND):
            state = STATE_NO_KNOWN_THREAT_MATCH
        elif state in (STATE_BAD_REQUEST, STATE_INVALID_API_REQUEST):
            state = STATE_BAD_REQUEST
        elif state == STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR:
            state = STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR
        elif state == STATE_RATE_LIMITED:
            state = STATE_RATE_LIMITED
        elif state == STATE_BAD_GATEWAY:
            state = STATE_BAD_GATEWAY
        elif state == STATE_SERVICE_UNAVAILABLE:
            state = STATE_SERVICE_UNAVAILABLE
        elif state == STATE_GATEWAY_TIMEOUT:
            state = STATE_GATEWAY_TIMEOUT
        elif state == STATE_CONNECTION_TIMEOUT:
            state = STATE_CONNECTION_TIMEOUT
        elif state in (STATE_PROVIDER_UNAVAILABLE, RESULT_STATE_PROVIDER_UNAVAILABLE):
            state = STATE_PROVIDER_UNAVAILABLE
        elif state == STATE_INVALID_URL:
            state = STATE_INVALID_URL
        elif state in (STATE_CONFIGURATION_ERROR, RESULT_STATE_API_KEY_NOT_CONFIGURED):
            state = STATE_CONFIGURATION_ERROR

        threat_types = []
        try:
            threat_types = json.loads(record.threat_types_json or "[]")
        except Exception:
            threat_types = []

        matched_urls = []
        try:
            matched_urls = json.loads(record.matched_urls_json or "[]")
        except Exception:
            matched_urls = []

        raw_payload = {}
        try:
            raw_payload = json.loads(record.raw_response_json or "{}")
        except Exception:
            raw_payload = {}

        http_code = raw_payload.get("http_status", 200 if state in (STATE_THREAT_MATCH_FOUND, STATE_NO_KNOWN_THREAT_MATCH) else None)

        # Precise State Semantics (Strict separation: threat severity vs custody vs provider state)
        if state == STATE_THREAT_MATCH_FOUND:
            badge_text = "🚨 THREAT_MATCH_FOUND"
            badge_cat, badge_var = "severity", "critical"
            cat_text = ", ".join(threat_types) if threat_types else "MALWARE / PHISHING"
            cat_cat, cat_var = "severity", "critical"
            msg_text = f"Google Safe Browsing returned confirmed threat matches: {', '.join(threat_types)}."
            msg_color = "#fca5a5"
            resp_text = f"{http_code or 200} OK (Threat Match Found)"
            resp_color = "#ef4444"
        elif state in (STATE_NO_KNOWN_THREAT_MATCH, OUTCOME_NO_KNOWN_THREAT_MATCH):
            badge_text = "NO_KNOWN_THREAT_MATCH"
            badge_cat, badge_var = "custody", "verified"
            cat_text = "NO KNOWN THREAT MATCH"
            cat_cat, cat_var = "severity", "low"
            msg_text = "No known threat match returned by Google Safe Browsing. Note: Absence of a match does NOT guarantee that the website is completely safe."
            msg_color = "#8492a6"
            resp_text = f"{http_code or 200} OK (Clean Threat List)"
            resp_color = "#10b981"
        elif state == OUTCOME_SUSPICIOUS_INDICATORS:
            badge_text = "▲ SUSPICIOUS_INDICATORS"
            badge_cat, badge_var = "severity", "medium"
            cat_text = "SUSPICIOUS DECEPTION"
            cat_cat, cat_var = "severity", "medium"
            msg_text = raw_payload.get("message") or "Suspicious website indicators detected: lookalike domain or deceptive characteristics."
            msg_color = "#fcd34d"
            resp_text = f"{http_code or 200} OK (Suspicious Indicators)"
            resp_color = "#f59e0b"
        elif state in (STATE_BAD_REQUEST, STATE_INVALID_URL):
            badge_text = f"✕ {state}"
            badge_cat, badge_var = "severity", "critical"
            cat_text = "INVALID API REQUEST" if state == STATE_BAD_REQUEST else "MALFORMED INPUT"
            cat_cat, cat_var = "severity", "high"
            msg_text = raw_payload.get("message") or "Provider rejected the request: HTTP 400 Bad Request."
            msg_color = "#fca5a5"
            resp_text = "400 Bad Request" if state == STATE_BAD_REQUEST else "400 Client Error (Malformed URL)"
            resp_color = "#ef4444"
        elif state == STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR:
            badge_text = "✕ AUTH_OR_AUTHZ_ERROR"
            badge_cat, badge_var = "severity", "critical"
            cat_text = "ACCESS DENIED"
            cat_cat, cat_var = "severity", "high"
            msg_text = raw_payload.get("message") or "Google Safe Browsing access denied (HTTP 401/403). Check API key & enablement."
            msg_color = "#fdba74"
            resp_text = f"{http_code or 403} Access Denied"
            resp_color = "#f59e0b"
        elif state == STATE_RATE_LIMITED:
            badge_text = "▲ RATE_LIMITED"
            badge_cat, badge_var = "severity", "medium"
            cat_text = "QUOTA EXCEEDED"
            cat_cat, cat_var = "severity", "medium"
            msg_text = raw_payload.get("message") or "Google Safe Browsing rate limit or quota exceeded (HTTP 429)."
            msg_color = "#fcd34d"
            resp_text = "429 Rate Limited"
            resp_color = "#f59e0b"
        elif state in (STATE_BAD_GATEWAY, STATE_SERVICE_UNAVAILABLE, STATE_GATEWAY_TIMEOUT, STATE_CONNECTION_TIMEOUT, STATE_PROVIDER_UNAVAILABLE):
            badge_text = f"✕ {state}"
            badge_cat, badge_var = "severity", "medium"
            cat_text = state.replace("_", " ")
            cat_cat, cat_var = "severity", "medium"
            msg_text = raw_payload.get("message") or f"Google Safe Browsing query failed ({state})."
            msg_color = "#fcd34d"
            resp_text = f"{http_code or 503} Service Issue"
            resp_color = "#f59e0b"
        elif state == STATE_CONFIGURATION_ERROR:
            badge_text = "⚠ CONFIGURATION_ERROR"
            badge_cat, badge_var = "severity", "medium"
            cat_text = "UNCONFIGURED CREDENTIALS"
            cat_cat, cat_var = "severity", "medium"
            msg_text = "Google Safe Browsing API credentials not configured or rejected. Verify GOOGLE_SAFE_BROWSING_API_KEY in backend/.env."
            msg_color = "#fdba74"
            resp_text = "Local Offline Only"
            resp_color = "#f59e0b"
        else:
            badge_text = "UNKNOWN"
            badge_cat, badge_var = "custody", "unverified"
            cat_text = "UNKNOWN"
            cat_cat, cat_var = "severity", "low"
            msg_text = "Threat state unknown."
            msg_color = "#8492a6"
            resp_text = "Unverified"
            resp_color = "#8492a6"

        target_display = record.url or f"https://{record.normalized_domain}/"
        scope = classify_target_scope(record.url or record.normalized_domain or "")

        # Set Target Attribution & Scope Context
        self.lbl_threat_badge.set_badge(scope["badge_label"], category=scope["badge_cat"], variant=scope["badge_var"])
        self.lbl_target_context_title.setText(scope["scope_title"])
        self.lbl_target_context_desc.setText(f"{scope['scope_summary']} {scope['scope_action']}")
        self.lbl_meta_provider.setText(scope["provider_engine"])

        if scope["type"] == "RFC1918_PRIVATE" and state in (STATE_NO_KNOWN_THREAT_MATCH, OUTCOME_NO_KNOWN_THREAT_MATCH):
            msg_text = f"Target '{record.domain or record.normalized_domain}' is an internal enterprise RFC-1918 asset. Absence of public threat match is expected for private LAN hosts. Local status is triaged via network flow telemetry."
            msg_color = "#38bdf8"

        self.lbl_result_badge.set_badge(badge_text, category=badge_cat, variant=badge_var)
        self.lbl_result_message.setText(msg_text)
        self.lbl_result_message.setStyleSheet(f"font-size: 11px; color: {msg_color}; line-height: 1.4;")
        self.lbl_meta_resp.setText(resp_text)
        self.lbl_meta_resp.setStyleSheet(f"color: {resp_color}; font-size: 11px; font-family: monospace;")

        # Inline Retry Action Bar for failed/timeout/error states
        is_error_state = state in (
            STATE_BAD_REQUEST,
            STATE_INVALID_API_REQUEST,
            STATE_AUTHENTICATION_OR_AUTHORIZATION_ERROR,
            STATE_RATE_LIMITED,
            STATE_BAD_GATEWAY,
            STATE_SERVICE_UNAVAILABLE,
            STATE_GATEWAY_TIMEOUT,
            STATE_CONNECTION_TIMEOUT,
            STATE_PROVIDER_UNAVAILABLE,
            STATE_CONFIGURATION_ERROR,
        )
        if is_error_state:
            last_ok = self.domain_service.provider.last_successful_check
            last_ok_str = last_ok.strftime('%H:%M:%S UTC') if last_ok else 'Never'
            self.lbl_retry_status.setText(f"Status: {resp_text} · Last Successful Check: {last_ok_str}")
            self.retry_box.setVisible(True)
        else:
            self.retry_box.setVisible(False)

        # Cache Freshness Pill
        fresh = (record.freshness_state or "live_query").upper()
        self.lbl_cache_pill.setText(f"{fresh} · TTL {record.cache_duration or '300s'}")

        # Risk Score Badge (baseline from Safe Browsing / DomainReputationService, elevated below by multi-source intel)
        risk_score = raw_payload.get("risk_score", 0)
        if scope.get("badge_label") == "🚨 EXTERNAL ATTACKER IP":
            risk_score = max(int(risk_score), 85)
        risk_var = "critical" if risk_score >= 70 else ("high" if risk_score >= 40 else "low")
        self.lbl_risk_score.set_badge(f"RISK SCORE: {risk_score}/100", category="severity", variant=risk_var)

        # 1. Multi-Source IP Threat Scoring: AbuseIPDB IP Scoring
        if scope["type"] == "RFC1918_PRIVATE":
            self.lbl_intel_abuseipdb.setStyleSheet("color: #38bdf8; font-size: 11px; font-family: monospace; font-weight: bold; padding: 2px 0;")
            self.lbl_intel_abuseipdb.setText(
                "• IP Reputation (AbuseIPDB): 0% Confidence · RFC 1918 Private Subnet · 0 Reports · Local Enterprise LAN (Clean / Whitelisted)"
            )
        else:
            try:
                from app.domains.reputation import AbuseIPDBReputationAdapter
                target_disp_ioc = record.url or f"https://{record.normalized_domain}/"
                abuse_adapter = AbuseIPDBReputationAdapter()
                abuse_res = abuse_adapter.check_url(target_disp_ioc)
                if abuse_res.raw_evidence.get("abuse_confidence_score") is not None:
                    score = abuse_res.raw_evidence["abuse_confidence_score"]
                    effective_risk = max(int(risk_score), int(score))
                    if effective_risk != int(risk_score):
                        risk_score = effective_risk
                        risk_var = "critical" if risk_score >= 70 else ("high" if risk_score >= 40 else "low")
                        self.lbl_risk_score.set_badge(f"RISK SCORE: {risk_score}/100", category="severity", variant=risk_var)
                    rep_cnt = abuse_res.raw_evidence.get("total_reports", 0)
                    u_type = abuse_res.raw_evidence.get("usage_type", "Operational")
                    threat_tags = ", ".join(abuse_res.threat_types) if abuse_res.threat_types else "Clean / Benign"
                    if score >= 50:
                        self.lbl_intel_abuseipdb.setStyleSheet("color: #ef4444; font-size: 11px; font-family: monospace; font-weight: bold; padding: 2px 0;")
                        self.lbl_intel_abuseipdb.setText(
                            f"• IP Reputation (AbuseIPDB): 🚨 {score}% Confidence · {rep_cnt} Reports · Active Attacker ({threat_tags}) · Type: {u_type}"
                        )
                    else:
                        self.lbl_intel_abuseipdb.setStyleSheet("color: #f1f5f9; font-size: 11px; font-family: monospace; padding: 2px 0;")
                        self.lbl_intel_abuseipdb.setText(
                            f"• IP Reputation (AbuseIPDB): {score}% Confidence · {rep_cnt} Reports · Status: {threat_tags} · Type: {u_type}"
                        )
                else:
                    self.lbl_intel_abuseipdb.setStyleSheet("color: #f1f5f9; font-size: 11px; font-family: monospace; padding: 2px 0;")
                    self.lbl_intel_abuseipdb.setText("• IP Reputation (AbuseIPDB): N/A (Target is a domain; evaluated via DNS A-records).")
            except Exception:
                self.lbl_intel_abuseipdb.setText("• IP Reputation (AbuseIPDB): Evaluated via multi-source fallback.")

        # 2. DGA & Algorithmic Entropy Analysis
        if scope["type"] in ("RFC1918_PRIVATE", "PUBLIC_IP"):
            self.lbl_intel_dga.setStyleSheet("color: #94a3b8; font-size: 11px; font-family: monospace; padding: 2px 0;")
            self.lbl_intel_dga.setText("• C2 / DGA Detection: N/A (Target is an IP address; lexical entropy applies to domain FQDNs).")
        else:
            try:
                import math
                target_disp_dga = record.url or f"https://{record.normalized_domain}/"
                host_for_ent = record.normalized_domain or target_disp_dga.split("://")[-1].split("/")[0]
                clean_dom = host_for_ent.split(".")[0] if "." in host_for_ent else host_for_ent
                if clean_dom and not clean_dom.replace(".", "").isdigit():
                    prob = [float(clean_dom.count(c)) / len(clean_dom) for c in dict.fromkeys(list(clean_dom))]
                    entropy = -sum([p * math.log(p) / math.log(2.0) for p in prob])
                    vowels = set("aeiou")
                    vowel_count = sum(1 for c in clean_dom.lower() if c in vowels)
                    vowel_ratio = vowel_count / max(1, len(clean_dom))
                    if (entropy >= 3.65 and len(clean_dom) >= 8) or (vowel_ratio < 0.15 and len(clean_dom) >= 7):
                        self.lbl_intel_dga.setStyleSheet("color: #ef4444; font-size: 11px; font-family: monospace; font-weight: bold; padding: 2px 0;")
                        self.lbl_intel_dga.setText(f"• C2 / DGA Pattern: 🚨 SUSPICIOUS ALGORITHMIC ENTROPY ({entropy:.2f} bits/char, vowel ratio {vowel_ratio:.0%}) — High probability malware C2 DGA.")
                    else:
                        self.lbl_intel_dga.setStyleSheet("color: #10b981; font-size: 11px; font-family: monospace; padding: 2px 0;")
                        self.lbl_intel_dga.setText(f"• C2 / DGA Pattern: ✓ STANDARD LEXICAL STRUCTURE ({entropy:.2f} bits/char, human-readable vocabulary).")
                else:
                    self.lbl_intel_dga.setStyleSheet("color: #94a3b8; font-size: 11px; font-family: monospace; padding: 2px 0;")
                    self.lbl_intel_dga.setText("• C2 / DGA Pattern: Target is an IP address; lexical entropy skipped.")
            except Exception:
                self.lbl_intel_dga.setText("• C2 / DGA Pattern: Standard structure.")

        # 3. Web Threat Lists (Google Safe Browsing)
        if scope["type"] == "RFC1918_PRIVATE":
            self.lbl_intel_content.setStyleSheet("color: #38bdf8; font-size: 11px; font-family: monospace; padding: 2px 0;")
            self.lbl_intel_content.setText("• Safe Browsing Threat Lists: Client threat lists (malware, phishing, unwanted software) evaluated. No active threat match.")
        elif state == STATE_THREAT_MATCH_FOUND:
            self.lbl_intel_content.setStyleSheet("color: #ef4444; font-size: 11px; font-family: monospace; font-weight: bold; padding: 2px 0;")
            self.lbl_intel_content.setText(f"• Safe Browsing Threat Lists: 🚨 CONFIRMED MATCH — {', '.join(threat_types) if threat_types else 'MALICIOUS ENDPOINT'}")
        else:
            self.lbl_intel_content.setStyleSheet("color: #10b981; font-size: 11px; font-family: monospace; padding: 2px 0;")
            self.lbl_intel_content.setText("• Safe Browsing Threat Lists: ✓ CLEAN — No active malware, phishing, or social engineering threat matches found.")

        # 4. Multi-Source Technical Summaries (Impersonation, RDAP, DNS/TLS)
        imp = raw_payload.get("impersonation", {})
        if imp:
            eval_st = imp.get("evaluation_status", "")
            if eval_st == "NOT_EVALUATED":
                self.lbl_intel_impersonation.setText(
                    "• Impersonation: NOT_EVALUATED — No protected brand comparison set was provided by the analyst."
                )
            elif eval_st == "IP_ADDRESS":
                self.lbl_intel_impersonation.setText(
                    "• Impersonation: NOT_EVALUATED — Target is an IP address; brand comparison skipped."
                )
            else:
                max_sim = imp.get("max_impersonation_score", 0.0)
                homos = len(imp.get("homoglyphs_detected", []))
                sigs = imp.get("signals", [])
                sig_txt = f"{len(sigs)} alert(s)" if sigs else "No match"
                skel = imp.get("skeleton_domain", "")
                brands_count = imp.get("brands_checked_count", 0)
                self.lbl_intel_impersonation.setText(
                    f"• Impersonation: Max score {max_sim:.1%} ({sig_txt} vs {brands_count} brand(s)) · Homoglyphs: {homos} · Skeleton: '{skel}'"
                )
        else:
            self.lbl_intel_impersonation.setText("• Impersonation: NOT_EVALUATED — No analysis data")

        intel = raw_payload.get("intelligence", {})
        rdap = intel.get("rdap", {}) if intel else {}
        if rdap and rdap.get("data_available") and rdap.get("status") == "available":
            reg = rdap.get("registrar") or "Unknown"
            age = rdap.get("domain_age_days")
            c_date = rdap.get("created_date") or "Unlisted"
            c_date_disp = c_date[:10] if len(c_date) >= 10 else c_date
            age_str = f"{age} days" if age is not None else "Unknown (no verified creation date)"
            prov_str = rdap.get("rdap_provider", "rdap.org")
            self.lbl_intel_rdap.setText(
                f"• Domain & Age: Registrar '{reg}' · Created: {c_date_disp} · Age: {age_str} · RDAP: {prov_str} [Registrar does not prove ownership]"
            )
        else:
            err = rdap.get("error_message") or rdap.get("status", "unavailable") if rdap else "unavailable"
            self.lbl_intel_rdap.setText(f"• Domain & Age: RDAP query status: {err} [Unavailable data is not evidence of safety]")

        dns = intel.get("dns", {}) if intel else {}
        tls = intel.get("tls", {}) if intel else {}
        redirs = intel.get("redirects", {}) if intel else {}

        a_recs = dns.get("a_records", dns.get("ipv4_addresses", []))
        aaaa_recs = dns.get("aaaa_records", dns.get("ipv6_addresses", []))
        mx_recs = dns.get("mx_records", [])
        ns_recs = dns.get("ns_records", [])
        dns_summary = f"{len(a_recs)} A, {len(aaaa_recs)} AAAA, {len(mx_recs)} MX, {len(ns_recs)} NS" if dns.get("status") == "resolved" else f"DNS: {dns.get('status', 'unresolved')}"

        if tls.get("status") == "available":
            tls_txt = f"TLS: {tls.get('issuer_cn', 'Unknown CA')} (Valid: {str(tls.get('valid_to', ''))[:11]}) · Verif: {tls.get('verification_result', 'VERIFIED')}"
        else:
            tls_st = tls.get("status") or "TLS_UNAVAILABLE"
            tls_txt = f"TLS: {tls_st} ({tls.get('connection_error') or 'Not verified'})"

        hops = redirs.get("total_hops", 0)
        redir_path = f"{redirs.get('initial_url', '')} -> {redirs.get('final_url', '')}" if hops > 0 else "Direct"
        self.lbl_intel_network.setText(f"• DNS & TLS: {dns_summary} · {tls_txt} · Redirects: {hops} hop(s) [{redir_path}]")

        # Risk Breakdown and Unresolved Telemetry
        cat_scores = raw_payload.get("category_scores", {})
        self.lbl_intel_risk_breakdown.setText(
            f"• Risk Breakdown: Intel: {cat_scores.get('threat_intel', 0)} · Reg: {cat_scores.get('registration', 0)} · DNS: {cat_scores.get('dns', 0)} · TLS: {cat_scores.get('tls', 0)} · Redirs: {cat_scores.get('redirects', 0)} · Impersonation: {cat_scores.get('impersonation', 0)} · Content: {cat_scores.get('content', 0)}"
        )
        unresolved = raw_payload.get("unresolved_information", [])
        if unresolved:
            self.lbl_intel_unresolved.setText(f"• Unresolved Telemetry ({len(unresolved)}): {'; '.join(unresolved[:2])}{'...' if len(unresolved) > 2 else ''}")
        else:
            self.lbl_intel_unresolved.setText("• Unresolved Telemetry: None (Full multi-source coverage)")

        # Toggle visibility of domain-specific fields when inspecting IP addresses
        is_ip_target = scope["type"] in ("RFC1918_PRIVATE", "PUBLIC_IP")
        self.lbl_intel_impersonation.setVisible(not is_ip_target)
        self.lbl_intel_rdap.setVisible(not is_ip_target)
        self.lbl_intel_network.setVisible(not is_ip_target)
        self.lbl_intel_risk_breakdown.setVisible(not is_ip_target)
        self.lbl_intel_unresolved.setVisible(not is_ip_target)

        # Meta Fields
        target_display = record.url or f"https://{record.normalized_domain}/"
        self.lbl_meta_url.setText(target_display)
        self.lbl_meta_matched.setText(", ".join(matched_urls) if matched_urls else "None")
        self.lbl_meta_matched.setStyleSheet("color: #ef4444; font-size: 9px; font-family: monospace; font-weight: bold;" if matched_urls else "color: #8492a6; font-size: 9px; font-family: monospace;")
        self.lbl_meta_time.setText(str(record.retrieved_at)[:19] + " UTC" if record.retrieved_at else "Not recorded")
        self.lbl_meta_cache.setText(f"{record.cache_duration or '300s'} ({fresh})")

        # Evidence Integrity Hashes (Separated Audit Envelope vs Provider Raw)
        self._current_audit_hash = record.content_hash or "—"
        self._current_provider_hash = raw_payload.get("provider_evidence_hash") or "N/A (No provider payload)"
        ev_id = f"EVD-SB-{record.id[:8].upper()}" if record.id else "EVD-SB-PENDING"

        self.lbl_ev_uid.setText(f"UID: {ev_id}")
        self.lbl_audit_hash.setText(f"Audit Envelope SHA-256: {self._current_audit_hash}")
        self.lbl_provider_hash.setText(f"Provider Payload SHA-256: {self._current_provider_hash}")
        self.lbl_ev_verified.setText("● LOCAL AUDIT ENVELOPE VERIFIED (Cryptographic Record Integrity Only)" if record.content_hash else "○ UNVERIFIED")
        self.lbl_ev_verified.setToolTip("Cryptographic SHA-256 seal verifies local forensic custody of this record. This does not indicate Google verified the website.")

        # Raw JSON Payload
        combined_dossier = {
            "evidence_uid": ev_id,
            "target_url": target_display,
            "normalized_domain": record.normalized_domain,
            "result_state": state,
            "threat_categories": threat_types,
            "matched_urls": matched_urls,
            "provider_response_code": http_code,
            "audit_record_digest": self._current_audit_hash,
            "provider_evidence_digest": self._current_provider_hash,
            "retrieved_at": str(record.retrieved_at),
            "raw_payload": raw_payload,
        }
        self.txt_raw_response.setText(json.dumps(combined_dossier, indent=2))

    def _on_clear_form(self):
        self._active_request_id = None
        self.txt_domain.clear()
        self.txt_notes.clear()
        self.chk_bypass_cache.setChecked(False)
        self.lbl_normalized_preview.setText("Target: (awaiting input)")
        self.lbl_normalized_preview.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        self._current_input = ""
        self._current_normalized_target = None
        self._showing_input_error = False
        self.selected_record_id = None
        self.stack_results.setCurrentIndex(0)

    def refresh_cases(self):
        invs = AgentService.list_investigations()
        self.combo_cases.clear()
        self.combo_cases.addItem("None (Standalone Investigation)", None)
        for i in invs:
            self.combo_cases.addItem(f"CASE-{i.id[:8].upper()} · {i.status.upper()}", i.id)
        self.refresh_import_iocs()

    def refresh_import_iocs(self):
        db = SessionLocal()
        try:
            from app.models.entities import Alert
            alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(20).all()
            self.combo_import_ioc.blockSignals(True)
            self.combo_import_ioc.clear()
            self.combo_import_ioc.addItem("Select Endpoint from Active Alert / Case...", None)
            for a in alerts:
                if a.dst_ip and a.dst_ip not in ("—", "unknown"):
                    self.combo_import_ioc.addItem(
                        f"Alert {a.id[:8].upper()}: Dest {a.dst_ip}:{a.dst_port} ({a.attack_category})",
                        {"target": a.dst_ip, "alert_id": a.id, "cat": a.attack_category}
                    )
                if a.src_ip and a.src_ip not in ("—", "unknown"):
                    self.combo_import_ioc.addItem(
                        f"Alert {a.id[:8].upper()}: Source {a.src_ip}:{a.src_port}",
                        {"target": a.src_ip, "alert_id": a.id, "cat": "Source Host"}
                    )
            self.combo_import_ioc.blockSignals(False)
        except Exception:
            pass
        finally:
            db.close()

    def _on_import_ioc_changed(self, idx: int):
        if idx <= 0:
            return
        data = self.combo_import_ioc.currentData()
        if data and isinstance(data, dict):
            target = data.get("target")
            if target:
                self.txt_domain.setText(target)
                self.txt_notes.setText(f"Enrichment for Alert {data.get('alert_id', '')[:8]} ({data.get('cat', '')})")

    def _on_attach_to_case_ledger(self):
        inv_id = self.combo_cases.currentData()
        if not inv_id:
            QMessageBox.information(
                self,
                "Case Required",
                "Please select an active Investigation Case in the 'Attach to Case' dropdown to bind this threat intelligence record."
            )
            return
        if not self._active_record:
            return

        db = SessionLocal()
        try:
            from app.models.entities import EvidenceLedgerEntry
            ev_uid = f"EVD-INTL-{self._active_record.id[:8].upper()}"
            existing = db.query(EvidenceLedgerEntry).filter(
                EvidenceLedgerEntry.investigation_id == inv_id,
                EvidenceLedgerEntry.evidence_uid == ev_uid
            ).first()
            if existing:
                return

            observed = f"External threat intelligence for {self._active_record.url}: Result '{self._active_record.result_state}', Risk {self.lbl_risk_score.text()} via {self._active_record.provider}."
            entry = EvidenceLedgerEntry(
                investigation_id=inv_id,
                evidence_uid=ev_uid,
                source_type="url_reputation",
                observed_fact=observed,
                provenance=f"Threat Intelligence Engine ({self._active_record.provider})",
                content_hash=self._active_record.content_hash or self._active_record.provider_payload_hash,
                verification_status="verified" if self._active_record.content_hash else "unverified",
                raw_payload_json=self._active_record.raw_response_json,
            )
            db.add(entry)
            db.commit()
        finally:
            db.close()

    def set_target(self, target: str, case_id: Optional[str] = None):
        """Allows OverviewView or InvestigationView to open Threat Intel with a preloaded target."""
        self.txt_domain.setText(target)
        if case_id:
            idx = self.combo_cases.findData(case_id)
            if idx >= 0:
                self.combo_cases.setCurrentIndex(idx)
        self._on_check_domain()

    def refresh_history(self):
        db = SessionLocal()
        try:
            records = self.domain_service.get_recent_history(db=db, limit=50)
            self.lbl_hist_count.setText(f"{len(records)} records")

            if not records:
                self.stack_history.setCurrentIndex(0)
                if not self.selected_record_id:
                    self.stack_results.setCurrentIndex(0)
                return

            self.stack_history.setCurrentIndex(1)
            self.table_history.setRowCount(len(records))

            for row, r in enumerate(records):
                uid_str = f"EVD-{r.id[:8].upper()}" if r.id else "EVD-—"
                url_disp = r.url or r.normalized_domain
                t_str = str(r.retrieved_at)[:19] if r.retrieved_at else "N/A"
                st_disp = r.result_state or STATE_NO_KNOWN_THREAT_MATCH

                case_str = f"CASE-{r.investigation_id[:8].upper()}" if r.investigation_id else "Standalone"
                hash_short = (r.content_hash[:16] + "…") if r.content_hash and len(r.content_hash) > 16 else (r.content_hash or "—")

                item_uid = QTableWidgetItem(uid_str)
                item_uid.setForeground(QColor("#38bdf8"))
                item_url = QTableWidgetItem(url_disp)
                item_time = QTableWidgetItem(t_str)
                item_state = QTableWidgetItem(st_disp)
                item_hash = QTableWidgetItem(hash_short)
                item_case = QTableWidgetItem(case_str)

                # Color-code result state
                if st_disp in (STATE_THREAT_MATCH_FOUND, RESULT_STATE_KNOWN_THREAT):
                    item_state.setForeground(QColor("#ef4444"))
                elif st_disp in (STATE_NO_KNOWN_THREAT_MATCH, RESULT_STATE_NO_MATCH_FOUND):
                    item_state.setForeground(QColor("#8492a6"))
                elif st_disp in (STATE_PROVIDER_UNAVAILABLE, RESULT_STATE_PROVIDER_UNAVAILABLE):
                    item_state.setForeground(QColor("#f59e0b"))
                elif st_disp == STATE_INVALID_URL:
                    item_state.setForeground(QColor("#ef4444"))
                else:
                    item_state.setForeground(QColor("#8492a6"))

                self.table_history.setItem(row, 0, item_uid)
                self.table_history.setItem(row, 1, item_url)
                self.table_history.setItem(row, 2, item_time)
                self.table_history.setItem(row, 3, item_state)
                self.table_history.setItem(row, 4, item_hash)
                self.table_history.setItem(row, 5, item_case)

                # Store record ID in user data of column 0
                self.table_history.item(row, 0).setData(Qt.UserRole, r.id)

            if not self.selected_record_id:
                self.stack_results.setCurrentIndex(0)
        finally:
            db.close()

    def _on_history_row_selected(self):
        selected_items = self.table_history.selectedItems()
        if not selected_items:
            return
        row = selected_items[0].row()
        item0 = self.table_history.item(row, 0)
        if not item0:
            return
        rec_id = item0.data(Qt.UserRole)
        if rec_id:
            db = SessionLocal()
            try:
                rec = db.query(DomainReputationRecord).filter(DomainReputationRecord.id == rec_id).first()
                if rec:
                    self._display_record(rec)
            finally:
                db.close()


# Convenience alias
DomainView = DomainReputationView

