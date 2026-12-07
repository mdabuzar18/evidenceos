import json
import getpass
from typing import Optional, List, Dict, Any

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QTextEdit, QSplitter, QMessageBox, QComboBox, QScrollArea, QInputDialog,
    QFrame, QGridLayout, QSizePolicy, QLineEdit
)
from PySide6.QtCore import Qt, Signal, QThreadPool
from PySide6.QtGui import QColor, QFont

from app.database.session import SessionLocal
from app.models.entities import (
    Alert, Investigation, ExplanationReviewRecord, IncidentReport,
    InvestigationRun, AgentRunExecution, InvestigationExecutionEvent,
    EvidenceLedgerEntry, HypothesisRecord,
)
from desktop.services.agent_service import AgentService
from desktop.services.dataset_service import DatasetService
from desktop.services.platform_service import PlatformService
from app.audit.service import AuditService
from app.investigation.timeline import AttackTimelineService
from app.investigation.network import NetworkRelationshipService
from desktop.widgets.forensic_components import (
    HypothesisEvidenceLinks, PhaseIndicator, NetworkConnectionPath, InvestigationStudioCanvas
)
from desktop.widgets.glass import GlassEvidenceCard, GlassInspectorPanel, GlassBadge
from desktop.widgets.investigation_activity import LiveAgentActivity, InvestigationReplayWidget
from desktop.widgets.attack_timeline import AttackTimelineWidget
from desktop.widgets.network_connections import NetworkConnectionWidget
from desktop.workers import AsyncWorker
from desktop.widgets.animation_helpers import AnimationManager


class InvestigationView(QWidget):
    """
    EVIDENCEOS 2.0 — Sequential Digital Forensics Investigation Workspace.
    Structured into three progressive stages:
    1. Context & Evidence Gathering
    2. Competing Hypotheses Evaluation (Strict Tri-State: SUPPORTED / REFUTED / UNRESOLVED)
    3. Dual-Tier Explanation, Review & Mandatory Human Analyst Sign-Off
    Plus collapsible Technical Execution Trace for deep agent telemetry.
    """
    execution_event = Signal(object)
    enrich_ioc = Signal(str, str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_inv_id = None
        self.selected_alert_id = None
        self._all_case_items = []
        self._tech_trace_expanded = False
        self._raw_payload_expanded = False
        self._active_worker = None
        self._running_alert_id = None
        self.reduced_motion = False
        self.execution_event.connect(self._on_execution_event)

        self._init_ui()
        self.refresh_investigations()

    def _init_ui(self):
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # Top-level vertical scroll area for comfortable single-column investigation
        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        scroll.setVerticalScrollBarPolicy(Qt.ScrollBarAsNeeded)

        container = QWidget()
        main_layout = QVBoxLayout(container)
        main_layout.setContentsMargins(14, 12, 14, 14)
        main_layout.setSpacing(10)

        # -------------------------------------------------------------
        # A. Event Context & Case Identity Header (Zone 1)
        # -------------------------------------------------------------
        header_card = GlassInspectorPanel(material="regular")
        hc_layout = QVBoxLayout(header_card)
        hc_layout.setContentsMargins(10, 8, 10, 8)
        hc_layout.setSpacing(6)

        # Row 1: Case Identifier & Summary
        r1 = QHBoxLayout()
        r1.setSpacing(10)

        v_case_meta = QVBoxLayout()
        v_case_meta.setSpacing(2)
        self.lbl_case_id = QLabel("No investigation selected")
        self.lbl_case_id.setStyleSheet("color: #38bdf8; font-size: 13px; font-weight: bold; font-family: monospace;")
        self.lbl_case_summary = QLabel("Choose an event from Alerts to view or begin an investigation.")
        self.lbl_case_summary.setWordWrap(True)
        self.lbl_case_summary.setMaximumWidth(420)
        self.lbl_case_summary.setStyleSheet("font-size: 11px;")
        v_case_meta.addWidget(self.lbl_case_id)
        v_case_meta.addWidget(self.lbl_case_summary)
        r1.addLayout(v_case_meta)
        r1.addStretch(1)

        # Independent Threat Severity indicator
        self.lbl_threat_severity = GlassBadge("SEVERITY: —", category="severity", variant="low")
        r1.addWidget(self.lbl_threat_severity)

        # Independent Hypothesis / Case Review indicator
        self.lbl_review_status = GlassBadge("NO CASE SELECTED", category="hypothesis", variant="unresolved")
        r1.addWidget(self.lbl_review_status)

        hc_layout.addLayout(r1)

        # Row 2: Case & Candidate Event Selector, Search, Dataset Ingestion & Run Action
        controls = QHBoxLayout()
        controls.setSpacing(8)

        lbl_sel = QLabel("Investigation Target:")
        lbl_sel.setObjectName("telemetryLabel")
        controls.addWidget(lbl_sel)

        self.txt_case_search = QLineEdit()
        self.txt_case_search.setPlaceholderText("Filter target ID, IP, or classification…")
        self.txt_case_search.setMinimumWidth(80)
        self.txt_case_search.setMaximumWidth(180)
        self.txt_case_search.textChanged.connect(self._filter_case_items)
        controls.addWidget(self.txt_case_search)

        self.combo_cases = QComboBox()
        self.combo_cases.setMinimumWidth(120)
        self.combo_cases.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.combo_cases.currentIndexChanged.connect(self._on_case_combo_changed)
        controls.addWidget(self.combo_cases, 1)

        self.btn_ingest_samples = QPushButton("＋ Ingest Samples")
        self.btn_ingest_samples.setObjectName("secondaryButton")
        self.btn_ingest_samples.setMaximumWidth(120)
        self.btn_ingest_samples.setToolTip("Ingest genuine network flow records from benchmark datasets (e.g. CIC-IDS2017) as candidate events.")
        self.btn_ingest_samples.clicked.connect(self._on_ingest_dataset_events)
        controls.addWidget(self.btn_ingest_samples)

        self.btn_run_agent = QPushButton("Run Investigation")
        self.btn_run_agent.setObjectName("actionButton")
        self.btn_run_agent.clicked.connect(self._on_run_new_investigation)
        self.btn_run_event_centric = self.btn_run_agent
        controls.addWidget(self.btn_run_agent)

        hc_layout.addLayout(controls)
        main_layout.addWidget(header_card)

        # Telemetry drawers (collapsible)
        self.agent_activity = LiveAgentActivity()
        main_layout.addWidget(self.agent_activity)
        self.btn_toggle_timeline = QPushButton("＋  Attack Timeline")
        self.btn_toggle_timeline.setCheckable(True)
        self.btn_toggle_timeline.toggled.connect(self._toggle_attack_timeline)
        main_layout.addWidget(self.btn_toggle_timeline)
        self.attack_timeline = AttackTimelineWidget()
        self.attack_timeline.recordActivated.connect(self._open_timeline_record)
        self.attack_timeline.hide()
        main_layout.addWidget(self.attack_timeline)
        self.btn_toggle_network = QPushButton("＋  Network Relationships")
        self.btn_toggle_network.setCheckable(True)
        self.btn_toggle_network.toggled.connect(self._toggle_network)
        main_layout.addWidget(self.btn_toggle_network)
        self.network_connections = NetworkConnectionWidget()
        self.network_connections.eventActivated.connect(self.set_alert_id)
        self.network_connections.hide()
        main_layout.addWidget(self.network_connections)
        self.btn_toggle_replay = QPushButton("＋  Investigation Replay")
        self.btn_toggle_replay.setCheckable(True)
        self.btn_toggle_replay.toggled.connect(self._toggle_replay)
        main_layout.addWidget(self.btn_toggle_replay)
        self.replay_widget = InvestigationReplayWidget()
        self.replay_widget.hide()
        main_layout.addWidget(self.replay_widget)

        # -------------------------------------------------------------
        # B. Investigation Studio (Zone 2: 3-Column Middle Workspace)
        # -------------------------------------------------------------
        # -------------------------------------------------------------
        # B. Investigation Studio (Zone 2: 3-Column Responsive Workspace)
        # -------------------------------------------------------------
        self.studio_zone = QSplitter(Qt.Horizontal)
        studio_zone = self.studio_zone
        studio_zone.setHandleWidth(6)
        studio_zone.setStyleSheet("QSplitter::handle { background: #1a2333; } QSplitter::handle:hover { background: #38bdf8; }")

        # Column 1: Event Fingerprint
        col_fingerprint = GlassInspectorPanel()
        col_fingerprint.setMinimumWidth(140)
        col_fingerprint.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        fp_layout = QVBoxLayout(col_fingerprint)
        fp_layout.setContentsMargins(10, 10, 10, 10)
        fp_layout.setSpacing(6)

        lbl_fp_title = QLabel("EVENT FINGERPRINT")
        lbl_fp_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        fp_layout.addWidget(lbl_fp_title)

        mono_font = PlatformService.get_monospace_font_family()

        # Structured forensic network tuple card
        self.fp_card = GlassEvidenceCard(material="subsurface", radius=6)
        fp_card_layout = QVBoxLayout(self.fp_card)
        fp_card_layout.setContentsMargins(6, 6, 6, 6)
        fp_card_layout.setSpacing(4)

        self.lbl_fp_uid = QLabel("Event UID: —")
        self.lbl_fp_uid.setStyleSheet(f"font-family: {mono_font}; font-size: 10px; color: #38bdf8; font-weight: bold;")
        fp_card_layout.addWidget(self.lbl_fp_uid)

        self.lbl_fp_time = QLabel("Timestamp: —")
        self.lbl_fp_time.setStyleSheet(f"font-family: {mono_font}; font-size: 9px; color: #94a3b8;")
        fp_card_layout.addWidget(self.lbl_fp_time)

        self.lbl_meta_5tuple = QLabel("5-Tuple: —")
        self.lbl_meta_5tuple.setWordWrap(True)
        fp_card_layout.addWidget(self.lbl_meta_5tuple)

        self.lbl_fp_src = QLabel("Src: —")
        self.lbl_fp_src.setStyleSheet(f"font-family: {mono_font}; font-size: 9px; color: #38bdf8;")
        fp_card_layout.addWidget(self.lbl_fp_src)

        self.lbl_fp_dst = QLabel("Dst: —")
        self.lbl_fp_dst.setStyleSheet(f"font-family: {mono_font}; font-size: 9px; color: #a78bfa;")
        fp_card_layout.addWidget(self.lbl_fp_dst)

        self.lbl_fp_proto = QLabel("Proto: —")
        self.lbl_fp_proto.setStyleSheet(f"font-family: {mono_font}; font-size: 9px; color: #94a3b8;")
        fp_card_layout.addWidget(self.lbl_fp_proto)

        fp_layout.addWidget(self.fp_card)

        self.lbl_meta_pred = QLabel("Detection Classification: —")
        self.lbl_meta_pred.setWordWrap(True)
        fp_layout.addWidget(self.lbl_meta_pred)

        self.lbl_meta_gt = QLabel("Dataset Label: Not available")
        self.lbl_meta_gt.setWordWrap(True)
        fp_layout.addWidget(self.lbl_meta_gt)

        self.lbl_meta_rounds = QLabel("Workflow: not run")
        self.lbl_meta_rounds.setWordWrap(True)
        fp_layout.addWidget(self.lbl_meta_rounds)

        # Animated Connection Route Instrument
        self.path_instrument = NetworkConnectionPath()
        fp_layout.addWidget(self.path_instrument)

        self.btn_enrich_ioc = QPushButton("Enrich in Threat Intel ↗")
        self.btn_enrich_ioc.setObjectName("secondaryButton")
        self.btn_enrich_ioc.setToolTip("Enrich investigation endpoints in Threat Intelligence workbench")
        self.btn_enrich_ioc.clicked.connect(self._on_enrich_threat_iocs)
        fp_layout.addWidget(self.btn_enrich_ioc)
        fp_layout.addStretch(1)

        # Column 2: Investigation Studio Canvas (Center Stage)
        col_canvas = GlassEvidenceCard()
        self.stage1_card = col_canvas  # Backwards compatibility alias
        col_canvas.setMinimumWidth(220)
        col_canvas.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        cv_layout = QVBoxLayout(col_canvas)
        cv_layout.setContentsMargins(8, 8, 8, 8)
        cv_layout.setSpacing(6)

        lbl_cv_title = QLabel("INVESTIGATION CANVAS & TOPOLOGY")
        lbl_cv_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        cv_layout.addWidget(lbl_cv_title)

        # Phase indicator timeline rail
        self.phase_indicator = PhaseIndicator()
        cv_layout.addWidget(self.phase_indicator)

        # Dynamic Evidence-to-Hypothesis Graph Canvas (Stretches to fill available space)
        self.studio_canvas = InvestigationStudioCanvas()
        cv_layout.addWidget(self.studio_canvas, 1)

        # Context Questions Table
        self.lbl_questions_summary = QLabel("Investigative Inquiries")
        self.lbl_questions_summary.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace; margin-top: 2px;")
        cv_layout.addWidget(self.lbl_questions_summary)

        self.table_questions = QTableWidget()
        self.table_questions.setColumnCount(4)
        self.table_questions.setHorizontalHeaderLabels(["UID", "Rnd", "Target", "Inquiries"])
        qh = self.table_questions.horizontalHeader()
        qh.setFixedHeight(24)
        qh.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; }")
        qh.setSectionResizeMode(0, QHeaderView.Interactive)
        qh.setSectionResizeMode(1, QHeaderView.Interactive)
        qh.setSectionResizeMode(2, QHeaderView.Interactive)
        qh.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table_questions.setColumnWidth(0, 60)
        self.table_questions.setColumnWidth(1, 45)
        self.table_questions.setColumnWidth(2, 65)
        self.table_questions.verticalHeader().setDefaultSectionSize(20)
        self.table_questions.verticalHeader().setVisible(False)
        self.table_questions.setFixedHeight(80)
        cv_layout.addWidget(self.table_questions)

        # Column 3: Competing Hypotheses Board
        col_hypo = GlassInspectorPanel()
        self.stage2_card = col_hypo  # Backwards compatibility alias
        col_hypo.setMinimumWidth(200)
        col_hypo.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Expanding)
        hypo_layout = QVBoxLayout(col_hypo)
        hypo_layout.setContentsMargins(8, 8, 8, 8)
        hypo_layout.setSpacing(6)

        lbl_s2_title = QLabel("COMPETING HYPOTHESES")
        lbl_s2_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        hypo_layout.addWidget(lbl_s2_title)

        lbl_s2_sub = QLabel("Tri-State: [SUPPORTED] [REFUTED] [UNRESOLVED]")
        lbl_s2_sub.setWordWrap(True)
        lbl_s2_sub.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        hypo_layout.addWidget(lbl_s2_sub)

        # Card 1: Malicious Activity
        card_mal = GlassInspectorPanel(material="subsurface", radius=6)
        cm_l = QVBoxLayout(card_mal)
        cm_l.setContentsMargins(6, 6, 6, 6)
        cm_l.setSpacing(4)
        h1_head = QHBoxLayout()
        lbl_cm_head = QLabel("H1 · MALICIOUS")
        lbl_cm_head.setObjectName("sectionEyebrow")
        self.lbl_cm_status = GlassBadge("NOT EVALUATED", category="hypothesis", variant="unresolved")
        h1_head.addWidget(lbl_cm_head)
        h1_head.addStretch(1)
        h1_head.addWidget(self.lbl_cm_status)
        cm_l.addLayout(h1_head)

        self.lbl_cm_stmt = QLabel("No persisted hypothesis.")
        self.lbl_cm_stmt.setWordWrap(True)
        self.lbl_cm_stmt.setStyleSheet("font-size: 9px;")
        self.link_cm = HypothesisEvidenceLinks()
        self.lbl_cm_eval = QLabel("No evaluation available.")
        self.lbl_cm_eval.setWordWrap(True)
        self.lbl_cm_eval.setStyleSheet("font-size: 9px;")
        cm_l.addWidget(self.lbl_cm_stmt)
        cm_l.addWidget(self.link_cm)
        cm_l.addWidget(self.lbl_cm_eval)
        hypo_layout.addWidget(card_mal)

        # Card 2: Benign Activity
        card_ben = GlassInspectorPanel(material="subsurface", radius=6)
        cb_l = QVBoxLayout(card_ben)
        cb_l.setContentsMargins(6, 6, 6, 6)
        cb_l.setSpacing(4)
        h2_head = QHBoxLayout()
        lbl_cb_head = QLabel("H2 · BENIGN SURGE")
        lbl_cb_head.setObjectName("sectionEyebrow")
        self.lbl_cb_status = GlassBadge("NOT EVALUATED", category="hypothesis", variant="unresolved")
        h2_head.addWidget(lbl_cb_head)
        h2_head.addStretch(1)
        h2_head.addWidget(self.lbl_cb_status)
        cb_l.addLayout(h2_head)

        self.lbl_cb_stmt = QLabel("No persisted hypothesis.")
        self.lbl_cb_stmt.setWordWrap(True)
        self.lbl_cb_stmt.setStyleSheet("font-size: 9px;")
        self.link_cb = HypothesisEvidenceLinks()
        self.lbl_cb_eval = QLabel("No evaluation available.")
        self.lbl_cb_eval.setWordWrap(True)
        self.lbl_cb_eval.setStyleSheet("font-size: 9px;")
        cb_l.addWidget(self.lbl_cb_stmt)
        cb_l.addWidget(self.link_cb)
        cb_l.addWidget(self.lbl_cb_eval)
        hypo_layout.addWidget(card_ben)

        # Card 3: Configuration Anomaly
        card_cfg = GlassInspectorPanel(material="subsurface", radius=6)
        cc_l = QVBoxLayout(card_cfg)
        cc_l.setContentsMargins(6, 6, 6, 6)
        cc_l.setSpacing(4)
        h3_head = QHBoxLayout()
        lbl_cc_head = QLabel("H3 · CONFIG ANOMALY")
        lbl_cc_head.setObjectName("sectionEyebrow")
        self.lbl_cc_status = GlassBadge("NOT EVALUATED", category="hypothesis", variant="unresolved")
        h3_head.addWidget(lbl_cc_head)
        h3_head.addStretch(1)
        h3_head.addWidget(self.lbl_cc_status)
        cc_l.addLayout(h3_head)

        self.lbl_cc_stmt = QLabel("No persisted hypothesis.")
        self.lbl_cc_stmt.setWordWrap(True)
        self.lbl_cc_stmt.setStyleSheet("font-size: 9px;")
        self.link_cc = HypothesisEvidenceLinks()
        self.lbl_cc_eval = QLabel("No evaluation available.")
        self.lbl_cc_eval.setWordWrap(True)
        self.lbl_cc_eval.setStyleSheet("font-size: 9px;")
        cc_l.addWidget(self.lbl_cc_stmt)
        cc_l.addWidget(self.link_cc)
        cc_l.addWidget(self.lbl_cc_eval)
        hypo_layout.addWidget(card_cfg)

        # Hypotheses Table (Preserved for backwards compatibility & selection)
        self.table_hypotheses = QTableWidget()
        self.table_hypotheses.setColumnCount(4)
        self.table_hypotheses.setHorizontalHeaderLabels(["UID", "Category", "Statement", "Status"])
        hh = self.table_hypotheses.horizontalHeader()
        hh.setFixedHeight(24)
        hh.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; }")
        hh.setSectionResizeMode(QHeaderView.Interactive)
        hh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.Stretch)
        hh.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_hypotheses.verticalHeader().setVisible(False)
        self.table_hypotheses.setFixedHeight(65)
        self.table_hypotheses.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_hypotheses.setSelectionMode(QTableWidget.SingleSelection)
        self.table_hypotheses.itemSelectionChanged.connect(self._on_hypothesis_selected)
        self.table_hypotheses.setVisible(False)

        # Evaluation Rationale Callout
        self.lbl_evaluation = QLabel("")
        self.lbl_evaluation.setWordWrap(True)
        self.lbl_evaluation.setStyleSheet("font-size: 9px; background: #0a0d10; padding: 4px; border-radius: 3px; border: 1px solid #222c3a; color: #e2e8f0; font-family: monospace;")
        self.lbl_evaluation.setVisible(False)
        hypo_layout.addWidget(self.lbl_evaluation)

        hypo_layout.addStretch(1)

        studio_zone.addWidget(col_fingerprint)
        studio_zone.addWidget(col_canvas)
        studio_zone.addWidget(col_hypo)
        studio_zone.setStretchFactor(0, 2)
        studio_zone.setStretchFactor(1, 5)
        studio_zone.setStretchFactor(2, 3)
        studio_zone.setSizes([205, 405, 340])

        main_layout.addWidget(studio_zone)

        # -------------------------------------------------------------
        # C. Forensic Evidence Ledger & Decision Sign-Off (Zone 3)
        # -------------------------------------------------------------
        card_bottom = GlassEvidenceCard()
        self.stage3_card = card_bottom  # Backwards compatibility alias
        bot_layout = QVBoxLayout(card_bottom)
        bot_layout.setContentsMargins(8, 8, 8, 8)
        bot_layout.setSpacing(6)

        lbl_ev_title = QLabel("FORENSIC EVIDENCE LEDGER & AUDIT TRAIL")
        lbl_ev_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        bot_layout.addWidget(lbl_ev_title)

        lbl_ev_sub = QLabel("Empirical Artifacts & Cryptographic Provenance · SHA-256 Verifiable")
        lbl_ev_sub.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace;")
        bot_layout.addWidget(lbl_ev_sub)

        self.table_evidence = QTableWidget()
        self.table_evidence.setColumnCount(6)
        self.table_evidence.setHorizontalHeaderLabels(["Evidence UID", "Source", "Observed Fact", "Timestamp UTC", "Provenance", "Digest"])
        eh = self.table_evidence.horizontalHeader()
        eh.setFixedHeight(28)
        eh.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; }")
        eh.setSectionResizeMode(0, QHeaderView.Interactive)
        eh.setSectionResizeMode(1, QHeaderView.Interactive)
        eh.setSectionResizeMode(2, QHeaderView.Stretch)
        eh.setSectionResizeMode(3, QHeaderView.Interactive)
        eh.setSectionResizeMode(4, QHeaderView.Interactive)
        eh.setSectionResizeMode(5, QHeaderView.Interactive)
        self.table_evidence.setColumnWidth(0, 80)
        self.table_evidence.setColumnWidth(1, 95)
        self.table_evidence.setColumnWidth(3, 130)
        self.table_evidence.setColumnWidth(4, 130)
        self.table_evidence.setColumnWidth(5, 75)
        self.table_evidence.verticalHeader().setDefaultSectionSize(22)
        self.table_evidence.verticalHeader().setVisible(False)
        self.table_evidence.setFixedHeight(145)
        self.table_evidence.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_evidence.setSelectionMode(QTableWidget.SingleSelection)
        self.table_evidence.itemSelectionChanged.connect(self._on_evidence_selected)
        bot_layout.addWidget(self.table_evidence)

        # Expandable Raw Evidence Payload Drawer
        self.btn_toggle_payload = QPushButton("▶  Technical Payload Details")
        self.btn_toggle_payload.setStyleSheet(
            "text-align: left; padding: 3px 8px; font-size: 9px; font-family: monospace; background: #0a0d10; color: #8492a6; border: 1px solid #222c3a; border-radius: 3px;"
        )
        self.btn_toggle_payload.clicked.connect(self._toggle_payload_view)
        bot_layout.addWidget(self.btn_toggle_payload)

        self.payload_container = QWidget()
        pl_layout = QVBoxLayout(self.payload_container)
        pl_layout.setContentsMargins(0, 0, 0, 0)
        self.txt_payload = QTextEdit()
        self.txt_payload.setReadOnly(True)
        self.txt_payload.setFixedHeight(90)
        pl_layout.addWidget(self.txt_payload)
        self.payload_container.setVisible(False)
        bot_layout.addWidget(self.payload_container)

        # Dual Attribution & Summary Box
        dual_box = GlassInspectorPanel(material="subsurface", radius=6)
        db_layout = QVBoxLayout(dual_box)
        db_layout.setContentsMargins(6, 6, 6, 6)
        db_layout.setSpacing(4)

        lbl_shap_head = QLabel("Model Attribution:")
        lbl_shap_head.setStyleSheet("color: #38bdf8; font-size: 10px; font-family: monospace; font-weight: bold;")
        db_layout.addWidget(lbl_shap_head)

        self.lbl_shap_text = QLabel("No model attribution is recorded for this investigation.")
        self.lbl_shap_text.setStyleSheet("font-size: 10px; font-family: monospace;")
        db_layout.addWidget(self.lbl_shap_text)

        lbl_genai_head = QLabel("Investigation Summary (legacy deterministic workflow):")
        lbl_genai_head.setStyleSheet("color: #818cf8; font-size: 10px; font-family: monospace; font-weight: bold; margin-top: 4px;")
        db_layout.addWidget(lbl_genai_head)

        self.lbl_genai_text = QLabel("No investigation summary is available.")
        self.lbl_genai_text.setWordWrap(True)
        self.lbl_genai_text.setStyleSheet("font-size: 10px;")
        db_layout.addWidget(self.lbl_genai_text)

        self.lbl_model_prediction = QLabel("Model prediction: not separately recorded.")
        self.lbl_model_prediction.setWordWrap(True)
        self.lbl_model_prediction.setStyleSheet("font-size: 10px;")
        db_layout.addWidget(self.lbl_model_prediction)

        self.lbl_limitations = QLabel("Limitations: no report limitations are recorded.")
        self.lbl_limitations.setWordWrap(True)
        self.lbl_limitations.setStyleSheet("font-size: 10px;")
        bot_layout.addWidget(self.lbl_limitations)

        bot_layout.addWidget(dual_box)

        # Automated Reviewer Assessment
        self.lbl_reviewer_notes = QLabel("No automated review is available.")
        self.lbl_reviewer_notes.setStyleSheet("font-size: 10px; color: #10b981; background: #0c2017; padding: 4px 8px; border-radius: 3px; border: 1px solid #065f46; font-family: monospace;")
        bot_layout.addWidget(self.lbl_reviewer_notes)

        # Human Analyst Decision Controls (With Mandatory Confirmation)
        decision_box = GlassInspectorPanel(material="subsurface", radius=6)
        dec_layout = QVBoxLayout(decision_box)
        dec_layout.setContentsMargins(6, 4, 6, 4)
        dec_layout.setSpacing(8)

        lbl_dec_note = QLabel("Mandatory Human Sign-Off (Forensic Authority):")
        lbl_dec_note.setWordWrap(True)
        lbl_dec_note.setStyleSheet("color: #8492a6; font-size: 10px; font-family: monospace; font-weight: bold;")
        dec_layout.addWidget(lbl_dec_note)

        decision_actions = QHBoxLayout()
        decision_actions.setSpacing(8)

        btn_confirm = QPushButton("✓  Confirm Incident")
        btn_confirm.setStyleSheet("background: #064e3b; color: #6ee7b7; font-size: 10px; font-weight: bold; padding: 4px 10px; border: 1px solid #059669;")
        btn_confirm.clicked.connect(lambda: self._set_human_verdict("confirmed_incident"))
        decision_actions.addWidget(btn_confirm)

        btn_fp = QPushButton("✗  False Positive")
        btn_fp.setStyleSheet("background: #450a0a; color: #fca5a5; font-size: 10px; font-weight: bold; padding: 4px 10px; border: 1px solid #dc2626;")
        btn_fp.clicked.connect(lambda: self._set_human_verdict("false_positive"))
        decision_actions.addWidget(btn_fp)

        btn_unres = QPushButton("?  Unresolved / Inconclusive")
        btn_unres.setStyleSheet("background: #451a03; color: #fcd34d; font-size: 10px; font-weight: bold; padding: 4px 10px; border: 1px solid #d97706;")
        btn_unres.clicked.connect(lambda: self._set_human_verdict("unresolved"))
        decision_actions.addWidget(btn_unres)
        dec_layout.addLayout(decision_actions)

        extra_actions = QHBoxLayout()
        extra_actions.setSpacing(8)
        self.btn_override_hypo = QPushButton("⚖  Override Hypothesis")
        self.btn_override_hypo.setObjectName("quietAction")
        self.btn_override_hypo.setToolTip("Analyst-in-the-loop: manually adjudicate H1/H2/H3 with signed justification")
        self.btn_override_hypo.clicked.connect(self._override_hypothesis)
        extra_actions.addWidget(self.btn_override_hypo)

        self.btn_export_attack = QPushButton("🛡  Export ATT&CK Layer")
        self.btn_export_attack.setObjectName("quietAction")
        self.btn_export_attack.setToolTip("Export MITRE ATT&CK Navigator v4.5 JSON layer for correlated campaigns")
        self.btn_export_attack.clicked.connect(self._export_attack_layer)
        extra_actions.addWidget(self.btn_export_attack)

        self.btn_add_note = QPushButton("📝  Add Case Note")
        self.btn_add_note.setObjectName("quietAction")
        self.btn_add_note.setToolTip("Attach a timestamped analyst note to this investigation dossier")
        self.btn_add_note.clicked.connect(self._add_case_note)
        extra_actions.addWidget(self.btn_add_note)
        extra_actions.addStretch(1)
        dec_layout.addLayout(extra_actions)

        intel_actions = QHBoxLayout()
        intel_actions.setSpacing(8)
        self.btn_run_debate = QPushButton("⚔  Red/Blue Debate")
        self.btn_run_debate.setObjectName("quietAction")
        self.btn_run_debate.setToolTip("Run Bayesian Red-Team vs Blue-Team adversarial debate over case evidence")
        self.btn_run_debate.clicked.connect(self._run_red_blue_debate)
        intel_actions.addWidget(self.btn_run_debate)

        self.btn_synth_rules = QPushButton("📜  Synthesize Rules")
        self.btn_synth_rules.setObjectName("quietAction")
        self.btn_synth_rules.setToolTip("Compile Sigma YAML, Suricata signature, and SOAR containment playbook")
        self.btn_synth_rules.clicked.connect(self._synthesize_detection_rules)
        intel_actions.addWidget(self.btn_synth_rules)
        intel_actions.addStretch(1)
        dec_layout.addLayout(intel_actions)

        self.lbl_review_history = QLabel("No analyst decisions recorded.")
        self.lbl_review_history.setTextFormat(Qt.PlainText)
        self.lbl_review_history.setWordWrap(True)
        self.lbl_review_history.setStyleSheet("color: #8492a6; font-size: 9px; font-family: monospace; border-top: 1px solid #222c3a; padding-top: 5px;")
        dec_layout.addWidget(self.lbl_review_history)

        # Synthesized Findings Table (Preserved for backwards compatibility)
        self.table_findings = QTableWidget()
        self.table_findings.setColumnCount(3)
        self.table_findings.setHorizontalHeaderLabels(["Finding ID", "Finding Type", "Finding Statement"])
        fh = self.table_findings.horizontalHeader()
        fh.setFixedHeight(26)
        fh.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; }")
        fh.setSectionResizeMode(QHeaderView.Interactive)
        fh.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        fh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        fh.setSectionResizeMode(2, QHeaderView.Stretch)
        self.table_findings.verticalHeader().setDefaultSectionSize(20)
        self.table_findings.verticalHeader().setVisible(False)
        self.table_findings.setFixedHeight(70)
        bot_layout.addWidget(self.table_findings)
        bot_layout.addWidget(decision_box)

        main_layout.addWidget(card_bottom)

        # -------------------------------------------------------------
        # D. Collapsible Technical Execution Trace
        # -------------------------------------------------------------
        self.btn_toggle_trace = QPushButton("▶  Recorded Workflow Details")
        self.btn_toggle_trace.setStyleSheet(
            "text-align: left; padding: 4px 8px; font-size: 10px; font-family: monospace; background: #0a0d10; color: #8492a6; border: 1px solid #222c3a; border-radius: 4px;"
        )
        self.btn_toggle_trace.clicked.connect(self._toggle_tech_trace)
        main_layout.addWidget(self.btn_toggle_trace)

        self.trace_container = QWidget()
        tr_layout = QVBoxLayout(self.trace_container)
        tr_layout.setContentsMargins(0, 0, 0, 0)
        self.table_agents = QTableWidget()
        self.table_agents.setColumnCount(2)
        self.table_agents.setHorizontalHeaderLabels(["Recorded Workflow Stage", "Recorded Status"])
        ah = self.table_agents.horizontalHeader()
        ah.setFixedHeight(26)
        ah.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; }")
        ah.setSectionResizeMode(QHeaderView.Stretch)
        ah.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_agents.verticalHeader().setDefaultSectionSize(20)
        self.table_agents.verticalHeader().setVisible(False)
        self.table_agents.setFixedHeight(110)
        tr_layout.addWidget(self.table_agents)
        self.trace_container.setVisible(False)
        self.btn_toggle_trace.setVisible(False)
        main_layout.addWidget(self.trace_container)

        scroll.setWidget(container)
        root_layout.addWidget(scroll)
        self.update_theme()

    def update_theme(self):
        from desktop.theme import MATERIALS
        mono_font = PlatformService.get_monospace_font_family()
        self.lbl_meta_5tuple.setStyleSheet(
            f"font-family: {mono_font}; font-size: 9px; color: {MATERIALS.text_primary}; "
            f"background: {MATERIALS.canvas}; padding: 3px 5px; border-radius: 3px; border: 1px solid {MATERIALS.edge_border};"
        )
        self.lbl_meta_pred.setStyleSheet(
            f"font-family: {mono_font}; font-size: 9px; color: {MATERIALS.accent}; "
            f"background: {MATERIALS.subsurface}; padding: 4px 6px; border-radius: 3px; border: 1px solid {MATERIALS.edge_border}; font-weight: bold;"
        )
        self.lbl_meta_gt.setStyleSheet(
            f"font-family: {mono_font}; font-size: 9px; color: {MATERIALS.hypothesis_supported}; "
            f"background: {MATERIALS.hypothesis_supported_bg}; padding: 4px 6px; border-radius: 3px; border: 1px solid {MATERIALS.hypothesis_supported_border}; font-weight: bold;"
        )
        self.lbl_meta_rounds.setStyleSheet(
            f"font-family: {mono_font}; font-size: 9px; color: {MATERIALS.text_secondary}; "
            f"background: {MATERIALS.subsurface}; padding: 4px 6px; border-radius: 3px; border: 1px solid {MATERIALS.edge_border};"
        )
        if hasattr(self, "studio_zone"):
            self.studio_zone.setStyleSheet(
                f"QSplitter::handle {{ background: {MATERIALS.edge_border}; }} QSplitter::handle:hover {{ background: {MATERIALS.accent}; }}"
            )
        if hasattr(self, "canvas"):
            self.canvas.update()
        if hasattr(self, "link_cm"):
            self.link_cm.update()
        if hasattr(self, "link_cb"):
            self.link_cb.update()
        if hasattr(self, "link_cc"):
            self.link_cc.update()

    def _toggle_payload_view(self):
        self._raw_payload_expanded = not self._raw_payload_expanded
        self.btn_toggle_payload.setText(
            "▼  Hide Technical Payload Details" if self._raw_payload_expanded
            else "▶  Technical Payload Details"
        )
        if self.reduced_motion:
            self.payload_container.setVisible(self._raw_payload_expanded)
            return

        if self._raw_payload_expanded:
            self.payload_container.setVisible(True)
            AnimationManager.instance().fade_in(self.payload_container, 180)
        else:
            self.payload_container.setVisible(False)

    def _toggle_tech_trace(self):
        self._tech_trace_expanded = not self._tech_trace_expanded
        self.btn_toggle_trace.setText(
            "▼  Recorded Workflow Details" if self._tech_trace_expanded
            else "▶  Recorded Workflow Details"
        )
        if self.reduced_motion:
            self.trace_container.setVisible(self._tech_trace_expanded)
            return

        if self._tech_trace_expanded:
            self.trace_container.setVisible(True)
            AnimationManager.instance().fade_in(self.trace_container, 180)
        else:
            self.trace_container.setVisible(False)

    def _toggle_replay(self, expanded):
        self.replay_widget.setVisible(expanded)
        self.btn_toggle_replay.setText("－  Investigation Replay" if expanded else "＋  Investigation Replay")

    def _toggle_attack_timeline(self, expanded):
        self.attack_timeline.setVisible(expanded)
        self.btn_toggle_timeline.setText("－  Attack Timeline" if expanded else "＋  Attack Timeline")

    def _toggle_network(self, expanded):
        self.network_connections.setVisible(expanded)
        self.btn_toggle_network.setText("－  Network Relationships" if expanded else "＋  Network Relationships")

    def _open_timeline_record(self, record):
        if record.get("kind") in {"observed_event", "correlated_event"}:
            self.set_alert_id(record.get("record_id"))
            return
        uid = record.get("evidence_uid")
        if uid:
            for row in range(self.table_evidence.rowCount()):
                item = self.table_evidence.item(row, 0)
                if item and item.text() == uid:
                    self.table_evidence.selectRow(row)
                    self.table_evidence.scrollToItem(item)
                    return
        finding_uid = record.get("finding_uid")
        if finding_uid:
            for row in range(self.table_findings.rowCount()):
                item = self.table_findings.item(row, 0)
                if item and item.text() == finding_uid:
                    self.table_findings.selectRow(row)
                    self.table_findings.scrollToItem(item)
                    return

    def _load_attack_timeline(self, investigation_id):
        db = SessionLocal()
        try:
            timeline = AttackTimelineService.reconstruct(db, investigation_id)
        except ValueError:
            timeline = None
        finally:
            db.close()
        self.attack_timeline.set_timeline(timeline)
        db = SessionLocal()
        try:
            relationships = NetworkRelationshipService.for_investigation(db, investigation_id)
        except ValueError:
            relationships = None
        finally:
            db.close()
        self.network_connections.set_relationships(relationships)

    def set_reduced_motion(self, enabled):
        self.reduced_motion = bool(enabled)
        self.agent_activity.set_reduced_motion(self.reduced_motion)
        self.attack_timeline.set_reduced_motion(self.reduced_motion)
        self.phase_indicator.set_reduced_motion(self.reduced_motion)
        self.studio_canvas.set_reduced_motion(self.reduced_motion)
        self.path_instrument.set_reduced_motion(self.reduced_motion)

    def _on_execution_event(self, record):
        self.agent_activity.apply_execution_event(record)
        stage = record.get("stage_key")
        phase = {
            "contextual_question_generation": 1,
            "hypothesis_generation": 1,
            "investigation_planning": 1,
            "evidence_gathering": 1,
            "evidence_retrieval": 1,
            "hypothesis_evaluation": 2,
            "investigation_flow_control": 2,
            "explanation_generation": 3,
            "explanation_review": 3,
        }.get(stage)
        if phase is not None and record.get("event_type") != "agent_started":
            self.phase_indicator.set_phase(phase)

    def _load_execution_history(self, investigation_id):
        db = SessionLocal()
        try:
            runs = db.query(InvestigationRun).filter(
                InvestigationRun.investigation_id == investigation_id
            ).order_by(InvestigationRun.run_number.asc()).all()
            if not runs:
                run_payload = None
                execution_payloads = []
                event_payloads = []
            else:
                run = runs[-1]
                executions = db.query(AgentRunExecution).filter(
                    AgentRunExecution.run_id == run.id
                ).order_by(AgentRunExecution.execution_order.asc()).all()
                run_payload = {"id": run.id, "run_number": run.run_number, "status": run.status}
                execution_payloads = [{
                    "agent_name": item.agent_name,
                    "status": item.status,
                    "started_at": item.started_at.isoformat() if item.started_at else None,
                    "finished_at": item.finished_at.isoformat() if item.finished_at else None,
                    "execution_time_ms": item.execution_time_ms,
                    "output_reference": item.output_reference,
                    "error_message": item.error_message,
                } for item in executions]
                events = db.query(InvestigationExecutionEvent).filter(
                    InvestigationExecutionEvent.run_id == run.id
                ).order_by(InvestigationExecutionEvent.sequence.asc()).all()
                event_payloads = [{
                    "id": event.id,
                    "run_id": event.run_id,
                    "sequence": event.sequence,
                    "event_type": event.event_type,
                    "stage_key": event.stage_key,
                    "agent_name": event.agent_name,
                    "status": event.status,
                    "occurred_at": event.occurred_at.isoformat() if event.occurred_at else None,
                    "details": json.loads(event.details_json or "{}"),
                    "output_reference": event.output_reference,
                    "error_message": event.error_message,
                } for event in events]
        finally:
            db.close()
        if not runs:
            self.agent_activity.summary.setText("No persisted agent execution history.")
        else:
            self.agent_activity.load_run(run_payload, execution_payloads)
        self.replay_widget.set_records(event_payloads)
        self.btn_toggle_replay.setEnabled(bool(event_payloads))
        if not runs:
            self.btn_toggle_replay.setChecked(False)
        self._load_attack_timeline(investigation_id)

    def _clear_execution_history(self):
        for node in self.agent_activity.nodes.values():
            node.reset()
        self.agent_activity.summary.setText("No persisted agent execution history.")
        self.replay_widget.set_records([])
        self.btn_toggle_replay.setChecked(False)
        self.btn_toggle_replay.setEnabled(False)
        self.attack_timeline.set_timeline(None)
        self.btn_toggle_timeline.setChecked(False)
        self.network_connections.set_relationships(None)
        self.btn_toggle_network.setChecked(False)

    def _filter_case_items(self, text: str = ""):
        search = (text or "").strip().lower()
        self.combo_cases.blockSignals(True)
        current_data = self.combo_cases.currentData()
        self.combo_cases.clear()

        # Dedicated placeholder ensuring zero contradictory state
        self.combo_cases.addItem("— Select Investigation Case or Event —", None)

        matching_idx = -1
        for item in self._all_case_items:
            label = item["label"]
            data = item["data"]
            if not search or search in label.lower():
                self.combo_cases.addItem(label, data)
                if current_data and isinstance(current_data, dict) and data.get("id") == current_data.get("id"):
                    matching_idx = self.combo_cases.count() - 1

        self.combo_cases.setCurrentIndex(matching_idx)
        self.combo_cases.blockSignals(False)

    def _on_ingest_dataset_events(self):
        try:
            alerts = DatasetService.ingest_benchmark_candidate_events(per_category_limit=2)
            self.refresh_investigations()
            QMessageBox.information(
                self,
                "Benchmark Events Ingested",
                f"Successfully ingested {len(alerts)} candidate benchmark events from CIC-IDS2017 research dataset.\n\n"
                "You can now select any candidate event to inspect features and run multi-agent investigations."
            )
        except Exception as e:
            QMessageBox.warning(self, "Ingestion Error", f"Could not ingest benchmark dataset events: {e}")

    def refresh_investigations(self):
        db = SessionLocal()
        try:
            invs = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
            investigated_alert_ids = {i.alert_id for i in invs if i.alert_id}

            alerts_query = db.query(Alert)
            if investigated_alert_ids:
                alerts_query = alerts_query.filter(~Alert.id.in_(investigated_alert_ids))
            candidate_alerts = alerts_query.order_by(Alert.timestamp.desc()).all()

            items = []
            for i in invs:
                alt = i.alert
                src = f"{alt.src_ip}:{alt.src_port}" if alt else "—"
                dst = f"{alt.dst_ip}:{alt.dst_port}" if alt else "—"
                proto = alt.protocol if alt else "TCP"
                cat = alt.attack_category if alt else "Incident"
                if alt and alt.source_dataset_id and "cicids" in str(alt.source_dataset_id).lower():
                    prov = f"CIC-IDS2017 #{alt.source_row_index if alt.source_row_index is not None else '0'}"
                elif alt and alt.source_dataset_id:
                    prov = f"Dataset {alt.source_dataset_id[:8]}"
                else:
                    prov = "Enterprise"
                label = f"CASE-{i.id[:8].upper()} · {i.status.upper()} · {src}→{dst} ({proto}) · {cat} · [{prov}]"
                items.append({
                    "label": label,
                    "data": {"type": "investigation", "id": i.id, "alert_id": i.alert_id}
                })

            for a in candidate_alerts:
                src = f"{a.src_ip}:{a.src_port}"
                dst = f"{a.dst_ip}:{a.dst_port}"
                proto = a.protocol or "TCP"
                cat = a.attack_category or "Candidate Flow"
                sev = (a.severity or "medium").upper()
                if a.source_dataset_id and "cicids" in str(a.source_dataset_id).lower():
                    prov = f"CIC-IDS2017 #{a.source_row_index if a.source_row_index is not None else '0'}"
                elif a.source_dataset_id:
                    prov = f"Dataset {a.source_dataset_id[:8]}"
                else:
                    prov = "Enterprise"
                label = f"EVENT: EVT-{a.id[:8].upper()} · {cat} · {src}→{dst} [{sev}] · [{prov}]"
                items.append({
                    "label": label,
                    "data": {"type": "alert", "id": a.id}
                })

            self._all_case_items = items
            search_text = self.txt_case_search.text() if hasattr(self, "txt_case_search") else ""
            self._filter_case_items(search_text)
        finally:
            db.close()

        target_inv_id = None
        if self.selected_alert_id:
            matching = next((i for i in invs if i.alert_id == self.selected_alert_id), None)
            if matching:
                target_inv_id = matching.id
            else:
                self.selected_inv_id = None
                self._show_alert_context(self.selected_alert_id)
                return
        elif self.selected_inv_id and any(i.id == self.selected_inv_id for i in invs):
            target_inv_id = self.selected_inv_id

        if target_inv_id:
            self.selected_inv_id = target_inv_id
            self._load_case_details(target_inv_id)
        else:
            self.selected_inv_id = None
            self.selected_alert_id = None
            self._clear_workspace()

    def set_alert_id(self, alert_id: str):
        """Focus the investigation workspace on the alert selected in the queue."""
        self.selected_alert_id = alert_id
        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.alert_id == alert_id).first()
            if inv:
                self.selected_inv_id = inv.id
                self.refresh_investigations()
                return
        finally:
            db.close()
        self.selected_inv_id = None
        self.refresh_investigations()
        self._show_alert_context(alert_id)

    def _show_alert_context(self, alert_id: str):
        self._clear_execution_history()
        self.selected_alert_id = alert_id
        self.selected_inv_id = None

        # Keep combo box in alignment
        self.combo_cases.blockSignals(True)
        for idx in range(self.combo_cases.count()):
            d = self.combo_cases.itemData(idx)
            if isinstance(d, dict) and d.get("type") == "alert" and d.get("id") == alert_id:
                self.combo_cases.setCurrentIndex(idx)
                break
        self.combo_cases.blockSignals(False)

        db = SessionLocal()
        try:
            alert = db.query(Alert).filter(Alert.id == alert_id).first()
            if not alert:
                self._clear_workspace()
                return

            prov_badge = ""
            if alert.source_dataset_id:
                if "cicids" in str(alert.source_dataset_id).lower():
                    prov_badge = f"CIC-IDS2017 Benchmark Flow #{alert.source_row_index if alert.source_row_index is not None else '0'}"
                elif "unsw" in str(alert.source_dataset_id).lower():
                    prov_badge = f"UNSW-NB15 Benchmark Flow #{alert.source_row_index if alert.source_row_index is not None else '0'}"
                else:
                    prov_badge = f"Dataset {alert.source_dataset_id[:8]} Row #{alert.source_row_index}"
            else:
                prov_badge = "Synthetic Benchmark Flow"

            self.lbl_case_id.setText(f"{self._event_uid(alert)} · NOT YET INVESTIGATED")
            self.lbl_case_summary.setText("Candidate event ready for 10-agent investigation. Click 'Run Investigation' to start.")
            self.lbl_meta_5tuple.setText(f"5-Tuple: {alert.src_ip}:{alert.src_port} → {alert.dst_ip}:{alert.dst_port} ({alert.protocol})")
            if hasattr(self, "lbl_fp_uid"):
                self.lbl_fp_uid.setText(f"Event UID: {self._event_uid(alert)}")
                self.lbl_fp_time.setText(f"Timestamp: {str(alert.timestamp)[:19] if alert.timestamp else '—'}")
                self.lbl_fp_src.setText(f"Src: {alert.src_ip or '—'} : {alert.src_port or '—'}")
                self.lbl_fp_dst.setText(f"Dst: {alert.dst_ip or '—'} : {alert.dst_port or '—'}")
                self.lbl_fp_proto.setText(f"Proto: {alert.protocol or '—'} / Port {alert.dst_port or '—'}")
            self.lbl_meta_pred.setText(f"MODEL PREDICTION: {alert.attack_category or 'Unclassified'}")
            raw = json.loads(alert.raw_features_json or "{}")
            label = raw.get("Label", raw.get("label", raw.get("attack_cat")))
            self.lbl_meta_gt.setText(f"DATASET GROUND TRUTH (Benchmark Reference): {label} · {prov_badge}" if label not in (None, "") else f"DATASET GROUND TRUTH: Not available · {prov_badge}")
            
            # Threat Severity vs Hypothesis Review
            sev_val = getattr(alert, "severity", None) or ("high" if label and str(label).upper() != "BENIGN" else "low")
            self.lbl_threat_severity.set_status(f"SEVERITY: {str(sev_val).upper()}", category="severity", variant=str(sev_val))
            self.lbl_review_status.set_status("NO ANALYST REVIEW", category="hypothesis", variant="unresolved")
            self.phase_indicator.set_phase(0)
            self.path_instrument.set_route(
                f"{alert.src_ip}:{alert.src_port}",
                f"{alert.dst_ip}:{alert.dst_port}",
                alert.protocol
            )
            self.studio_canvas.set_case_data(
                {"id": alert.id, "uid": f"EVT-{alert.id[:8].upper()}", "classification": alert.attack_category or "Unclassified"},
                [],
                []
            )
            for table in (self.table_questions, self.table_evidence, self.table_hypotheses, self.table_findings, self.table_agents):
                table.setRowCount(0)
            self.lbl_cm_status.set_status("NOT EVALUATED", category="hypothesis", variant="unresolved")
            self.lbl_cb_status.set_status("NOT EVALUATED", category="hypothesis", variant="unresolved")
            self.lbl_cc_status.set_status("NOT EVALUATED", category="hypothesis", variant="unresolved")
            self.lbl_cm_stmt.setText("No persisted hypothesis.")
            self.lbl_cb_stmt.setText("No persisted hypothesis.")
            self.lbl_cc_stmt.setText("No persisted hypothesis.")
            for link in (self.link_cm, self.link_cb, self.link_cc):
                link.set_evidence([], [])
            self.lbl_cm_eval.setText("No evaluation available.")
            self.lbl_cb_eval.setText("No evaluation available.")
            self.lbl_cc_eval.setText("No evaluation available.")
            self.lbl_shap_text.setText("No model attribution is recorded for this investigation.")
            self.lbl_meta_rounds.setText("Workflow: not run")
            self.lbl_genai_text.setText("An investigation has not been run for this event.")
            self.lbl_model_prediction.setText("Model prediction: not separately recorded.")
            self.lbl_limitations.setText("Limitations: no investigation report exists yet.")
            self.lbl_reviewer_notes.setText("No automated review is available.")
            self.agent_activity.summary.setText("Event ready for investigation. Click 'Run Investigation' below.")
            self.btn_run_agent.setEnabled(True)
            self.btn_run_agent.setText("Run Investigation")
        except (TypeError, ValueError, json.JSONDecodeError):
            self.lbl_genai_text.setText("Event details could not be parsed.")
        finally:
            db.close()

    @staticmethod
    def _event_uid(alert):
        return f"EVT-{alert.id[:8].upper()}"

    @staticmethod
    def _mono_font(font):
        font.setStyleHint(QFont.Monospace)
        font.setFamily(PlatformService.get_monospace_font_family())
        return font

    @staticmethod
    def _parse_evidence_uids(value):
        if isinstance(value, list):
            return [str(uid) for uid in value]
        try:
            parsed = json.loads(value or "[]")
            return [str(uid) for uid in parsed] if isinstance(parsed, list) else []
        except (TypeError, ValueError, json.JSONDecodeError):
            return []

    def _clear_workspace(self):
        self._clear_execution_history()
        self.selected_inv_id = None
        self.selected_alert_id = None

        self.combo_cases.blockSignals(True)
        self.combo_cases.setCurrentIndex(-1)
        self.combo_cases.blockSignals(False)

        self.lbl_case_id.setText("No investigation selected")
        self.lbl_case_summary.setText("Choose an investigation case or candidate event from the dropdown above to begin.")
        self.lbl_meta_5tuple.setText("5-Tuple: —")
        if hasattr(self, "lbl_fp_uid"):
            self.lbl_fp_uid.setText("Event UID: —")
            self.lbl_fp_time.setText("Timestamp: —")
            self.lbl_fp_src.setText("Src: —")
            self.lbl_fp_dst.setText("Dst: —")
            self.lbl_fp_proto.setText("Proto: —")
        self.lbl_meta_pred.setText("Detection Classification: —")
        self.lbl_meta_gt.setText("Dataset Label: Not available")
        self.lbl_meta_rounds.setText("Workflow: not run")
        self.lbl_threat_severity.set_status("SEVERITY: —", category="severity", variant="low")
        self.lbl_review_status.set_status("NO CASE SELECTED", category="hypothesis", variant="unresolved")
        self.phase_indicator.set_phase(0)
        self.path_instrument.set_route("—", "—", "—")
        self.studio_canvas.set_case_data(None, [], [])
        self.lbl_genai_text.setText("")
        self.lbl_reviewer_notes.setText("No automated review is available.")
        self.lbl_limitations.setText("Limitations: no investigation report exists yet.")
        self.lbl_model_prediction.setText("Model prediction: not separately recorded.")
        self.lbl_shap_text.setText("No model attribution is recorded for this investigation.")
        self.table_questions.setRowCount(0)
        self.table_evidence.setRowCount(0)
        self.table_hypotheses.setRowCount(0)
        self.table_findings.setRowCount(0)
        self.table_agents.setRowCount(0)
        for label in (self.lbl_cm_stmt, self.lbl_cb_stmt, self.lbl_cc_stmt):
            label.setText("No persisted hypothesis.")
        self.lbl_cm_status.set_status("NOT EVALUATED", category="hypothesis", variant="unresolved")
        self.lbl_cb_status.set_status("NOT EVALUATED", category="hypothesis", variant="unresolved")
        self.lbl_cc_status.set_status("NOT EVALUATED", category="hypothesis", variant="unresolved")
        for link in (self.link_cm, self.link_cb, self.link_cc):
            link.set_evidence([], [])
        for label in (self.lbl_cm_eval, self.lbl_cb_eval, self.lbl_cc_eval):
            label.setText("No evaluation available.")
        self.agent_activity.summary.setText("No investigation selected.")
        self.btn_run_agent.setEnabled(False)
        self.btn_run_agent.setText("Run Investigation")

    def _on_case_combo_changed(self, idx):
        if idx < 0:
            return
        data = self.combo_cases.currentData()
        if not data:
            self.selected_inv_id = None
            self.selected_alert_id = None
            self._clear_workspace()
            return

        if isinstance(data, dict):
            item_type = data.get("type")
            target_id = data.get("id")
            if item_type == "investigation":
                self.selected_inv_id = target_id
                self.selected_alert_id = data.get("alert_id")
                self._load_case_details(target_id)
            elif item_type == "alert":
                self.selected_inv_id = None
                self.selected_alert_id = target_id
                self._show_alert_context(target_id)
        elif isinstance(data, str):
            self.selected_inv_id = data
            self._load_case_details(data)

    def _load_case_details(self, inv_id: str):
        inv = AgentService.get_investigation(inv_id)
        if not inv:
            return
        self.selected_inv_id = inv.id

        # Keep combo box in perfect alignment
        self.combo_cases.blockSignals(True)
        for idx in range(self.combo_cases.count()):
            d = self.combo_cases.itemData(idx)
            if isinstance(d, dict) and d.get("type") == "investigation" and d.get("id") == inv.id:
                self.combo_cases.setCurrentIndex(idx)
                break
            elif isinstance(d, str) and d == inv.id:
                self.combo_cases.setCurrentIndex(idx)
                break
        self.combo_cases.blockSignals(False)

        self.lbl_case_id.setText(f"CASE-{inv.id[:8].upper()} · {inv.status.upper()}")
        self.lbl_case_summary.setText(inv.summary or "Multi-Agent Event-Centric Intrusion Investigation")

        # Load Event Metadata with strict distinction
        alert = inv.alert
        if alert:
            self.path_instrument.set_route(
                f"{alert.src_ip}:{alert.src_port}",
                f"{alert.dst_ip}:{alert.dst_port}",
                alert.protocol
            )
            self.lbl_meta_5tuple.setText(f"5-Tuple: {alert.src_ip}:{alert.src_port} -> {alert.dst_ip}:{alert.dst_port} ({alert.protocol})")
            if hasattr(self, "lbl_fp_uid"):
                self.lbl_fp_uid.setText(f"Event UID: {self._event_uid(alert)}")
                self.lbl_fp_time.setText(f"Timestamp: {str(alert.timestamp)[:19] if alert.timestamp else '—'}")
                self.lbl_fp_src.setText(f"Src: {alert.src_ip or '—'} : {alert.src_port or '—'}")
                self.lbl_fp_dst.setText(f"Dst: {alert.dst_ip or '—'} : {alert.dst_port or '—'}")
                self.lbl_fp_proto.setText(f"Proto: {alert.protocol or '—'} / Port {alert.dst_port or '—'}")
            confidence = f" · stored confidence {alert.confidence:.1%}" if alert.confidence is not None else ""
            self.lbl_meta_pred.setText(f"MODEL PREDICTION: {alert.attack_category or 'Unclassified'}{confidence}")

            raw = {}
            try:
                raw = json.loads(alert.raw_features_json or "{}")
            except Exception:
                raw = {}
            gt = raw.get("Label", raw.get("label", raw.get("attack_cat", None)))
            prov_label = f" · CIC-IDS2017 Flow #{alert.source_row_index}" if alert.source_dataset_id and "cicids" in str(alert.source_dataset_id).lower() else (f" · UNSW-NB15 Flow #{alert.source_row_index}" if alert.source_dataset_id and "unsw" in str(alert.source_dataset_id).lower() else (" · Synthetic Benchmark" if not alert.source_dataset_id else f" · Dataset {alert.source_dataset_id[:8]}"))
            if gt:
                self.lbl_meta_gt.setText(f"DATASET GROUND TRUTH (Benchmark Reference): {gt}{prov_label}")
                self.lbl_meta_gt.setStyleSheet("font-family: monospace; font-size: 10px; color: #81b6a5; background: #14251f; padding: 2px 6px; border-radius: 3px; border: 1px solid #059669; font-weight: bold;")
            else:
                self.lbl_meta_gt.setText(f"DATASET GROUND TRUTH: Not available{prov_label}")
                self.lbl_meta_gt.setStyleSheet("font-family: monospace; font-size: 10px; color: #9aa9a5; background: #0d1416; padding: 2px 6px; border-radius: 3px; border: 1px solid #26383a; font-weight: bold;")

        if getattr(inv, "rounds_count", None):
            self.lbl_meta_rounds.setText(f"Workflow: Event-Centric Multi-Agent ({inv.rounds_count} Round{'s' if inv.rounds_count > 1 else ''})")
        else:
            self.lbl_meta_rounds.setText("Workflow: Event-Centric Multi-Agent")

        # Separate Threat Severity from Hypothesis Review
        if alert:
            sev_val = getattr(alert, "severity", None) or "medium"
            self.lbl_threat_severity.set_status(f"SEVERITY: {str(sev_val).upper()}", category="severity", variant=str(sev_val))
        else:
            self.lbl_threat_severity.set_status("SEVERITY: UNKNOWN", category="severity", variant="low")

        h_status = getattr(inv, "human_review_status", "pending_review") or "pending_review"
        if h_status not in ("pending_review", "pending", "unresolved"):
            self.phase_indicator.set_phase(3)
        elif getattr(inv, "hypotheses", None):
            self.phase_indicator.set_phase(2)
        elif getattr(inv, "evidence_ledger", None) or getattr(inv, "evidence_records", None):
            self.phase_indicator.set_phase(1)
        else:
            self.phase_indicator.set_phase(0)

        if h_status in ("confirmed_incident", "confirmed", "incident"):
            self.lbl_review_status.set_status("CONFIRMED INCIDENT", category="hypothesis", variant="supported")
        elif h_status in ("false_positive", "rejected", "refuted"):
            self.lbl_review_status.set_status("FALSE POSITIVE", category="hypothesis", variant="refuted")
        else:
            self.lbl_review_status.set_status("PENDING REVIEW", category="hypothesis", variant="unresolved")

        if not self.reduced_motion:
            AnimationManager.instance().fade_in(self.stage1_card, 150)
            AnimationManager.instance().fade_in(self.stage2_card, 180)
        review_actions = getattr(inv, "review_actions", []) or []
        if review_actions:
            recent = sorted(review_actions, key=lambda item: item.created_at, reverse=True)[:3]
            lines = []
            for action in recent:
                actor = action.audit_event.actor if action.audit_event else "unknown actor"
                stamp = action.created_at.strftime("%Y-%m-%d %H:%M UTC") if action.created_at else "time unavailable"
                line = f"{stamp} · {actor} · {action.verdict.replace('_', ' ').upper()}"
                if action.notes:
                    line += f" — {action.notes}"
                lines.append(line)
            self.lbl_review_history.setText("\n".join(lines))
        else:
            self.lbl_review_history.setText("No analyst decisions recorded.")

        # 1. Questions Table
        questions = getattr(inv, "questions", []) or []
        self.table_questions.setRowCount(len(questions))
        for r_idx, q in enumerate(questions):
            item_uid = QTableWidgetItem(q.question_uid)
            item_uid.setForeground(QColor("#70c9c1"))
            item_rnd = QTableWidgetItem(f"R{q.round_number}")
            item_src = QTableWidgetItem(q.target_source.upper())
            item_src.setForeground(QColor("#8fa5a0"))
            item_txt = QTableWidgetItem(q.question_text)

            self.table_questions.setItem(r_idx, 0, item_uid)
            self.table_questions.setItem(r_idx, 1, item_rnd)
            self.table_questions.setItem(r_idx, 2, item_src)
            self.table_questions.setItem(r_idx, 3, item_txt)

        # 2. Evidence Table
        ledger = sorted(getattr(inv, "evidence_ledger", []) or [], key=lambda e: e.timestamp.timestamp() if e.timestamp else 0)
        records = sorted(getattr(inv, "evidence_records", []) or [], key=lambda e: e.timestamp.timestamp() if e.timestamp else 0)
        items_count = max(len(ledger), len(records))
        self.table_evidence.setRowCount(items_count)

        if ledger:
            for r_idx, e in enumerate(ledger):
                item_uid = QTableWidgetItem(e.evidence_uid)
                item_uid.setData(Qt.UserRole, e.raw_payload_json)
                item_uid.setForeground(QColor("#70c9c1"))
                item_src = QTableWidgetItem(e.source_type.replace("_", " ").title())
                item_fact = QTableWidgetItem(e.observed_fact)
                item_time = QTableWidgetItem(e.timestamp.strftime("%Y-%m-%d %H:%M:%S") if e.timestamp else "Not recorded")
                item_provenance = QTableWidgetItem(e.provenance or "Not recorded")
                item_digest = QTableWidgetItem("Digest recorded" if e.content_hash else "No digest")
                item_digest.setToolTip("SHA-256 value is stored; this screen does not recalculate it." if e.content_hash else "No content digest is stored for this record.")
                item_digest.setForeground(QColor("#81b6a5") if e.content_hash else QColor("#c79a68"))
                item_time.setFont(self._mono_font(item_time.font()))

                self.table_evidence.setItem(r_idx, 0, item_uid)
                self.table_evidence.setItem(r_idx, 1, item_src)
                self.table_evidence.setItem(r_idx, 2, item_fact)
                self.table_evidence.setItem(r_idx, 3, item_time)
                self.table_evidence.setItem(r_idx, 4, item_provenance)
                self.table_evidence.setItem(r_idx, 5, item_digest)
        else:
            for r_idx, ev in enumerate(records):
                item_uid = QTableWidgetItem(ev.evidence_uid)
                item_uid.setData(Qt.UserRole, ev.original_record_json)
                item_uid.setForeground(QColor("#70c9c1"))
                item_src = QTableWidgetItem("Traffic Flow")
                item_fact = QTableWidgetItem(f"Flow Record Row #{ev.source_row_id}")
                item_time = QTableWidgetItem(ev.timestamp.strftime("%Y-%m-%d %H:%M:%S") if ev.timestamp else "Not recorded")
                item_provenance = QTableWidgetItem(f"{ev.source_dataset_id or 'Source not recorded'} · row {ev.source_row_id or 'unknown'}")
                item_digest = QTableWidgetItem("Digest recorded" if ev.content_hash else "No digest")
                item_digest.setToolTip("SHA-256 value is stored; this screen does not recalculate it." if ev.content_hash else "No content digest is stored for this record.")
                item_digest.setForeground(QColor("#81b6a5") if ev.content_hash else QColor("#c79a68"))
                item_time.setFont(self._mono_font(item_time.font()))

                self.table_evidence.setItem(r_idx, 0, item_uid)
                self.table_evidence.setItem(r_idx, 1, item_src)
                self.table_evidence.setItem(r_idx, 2, item_fact)
                self.table_evidence.setItem(r_idx, 3, item_time)
                self.table_evidence.setItem(r_idx, 4, item_provenance)
                self.table_evidence.setItem(r_idx, 5, item_digest)

        if items_count > 0:
            self.table_evidence.selectRow(0)

        # 3. Hypotheses Table & 3 Dedicated Cards
        for label in (self.lbl_cm_status, self.lbl_cb_status, self.lbl_cc_status):
            label.set_status("UNRESOLVED", category="hypothesis", variant="unresolved")
        for label in (self.lbl_cm_stmt, self.lbl_cb_stmt, self.lbl_cc_stmt):
            label.setText("No persisted hypothesis in this category.")
        for label in (self.lbl_cm_eval, self.lbl_cb_eval, self.lbl_cc_eval):
            label.setText("No evaluation explanation recorded.")
        for link in (self.link_cm, self.link_cb, self.link_cc):
            link.set_evidence([], [])
        hypotheses = getattr(inv, "hypotheses", []) or []
        self.table_hypotheses.setRowCount(len(hypotheses))
        for r_idx, h in enumerate(hypotheses):
            item_uid = QTableWidgetItem(h.hypothesis_uid)
            item_uid.setData(Qt.UserRole, {
                "stmt": h.statement,
                "cat": h.category,
                "rat": h.rationale,
                "status": h.status,
                "expl": h.evaluation_explanation,
                "evidence": h.supporting_evidence_uids_json,
            })
            item_uid.setForeground(QColor("#70c9c1"))

            item_cat = QTableWidgetItem(h.category.upper())
            item_stmt = QTableWidgetItem(h.statement)
            item_status = QTableWidgetItem(h.status)

            if h.status == "SUPPORTED":
                item_status.setForeground(QColor("#81b6a5"))
            elif h.status == "REFUTED":
                item_status.setForeground(QColor("#c97870"))
            else:
                item_status.setForeground(QColor("#d6a769"))

            self.table_hypotheses.setItem(r_idx, 0, item_uid)
            self.table_hypotheses.setItem(r_idx, 1, item_cat)
            self.table_hypotheses.setItem(r_idx, 2, item_stmt)
            self.table_hypotheses.setItem(r_idx, 3, item_status)

            # Update dedicated cards with independent hypothesis evaluation badges
            var = "supported" if h.status == "SUPPORTED" else ("refuted" if h.status == "REFUTED" else "unresolved")
            if h.category == "malicious":
                self.lbl_cm_status.set_status(h.status, category="hypothesis", variant=var)
                self.lbl_cm_stmt.setText(h.statement)
                self.link_cm.set_evidence(self._parse_evidence_uids(h.supporting_evidence_uids_json), self._parse_evidence_uids(h.contradicting_evidence_uids_json))
                self.lbl_cm_eval.setText(h.evaluation_explanation or "No evaluation explanation recorded.")
            elif h.category == "benign":
                self.lbl_cb_status.set_status(h.status, category="hypothesis", variant=var)
                self.lbl_cb_stmt.setText(h.statement)
                self.link_cb.set_evidence(self._parse_evidence_uids(h.supporting_evidence_uids_json), self._parse_evidence_uids(h.contradicting_evidence_uids_json))
                self.lbl_cb_eval.setText(h.evaluation_explanation or "No evaluation explanation recorded.")
            elif h.category == "configuration":
                self.lbl_cc_status.set_status(h.status, category="hypothesis", variant=var)
                self.lbl_cc_stmt.setText(h.statement)
                self.link_cc.set_evidence(self._parse_evidence_uids(h.supporting_evidence_uids_json), self._parse_evidence_uids(h.contradicting_evidence_uids_json))
                self.lbl_cc_eval.setText(h.evaluation_explanation or "No evaluation explanation recorded.")

        if hypotheses:
            self.table_hypotheses.selectRow(0)

        # Update dynamic studio canvas
        ev_dicts = []
        for e in (ledger if ledger else records):
            ev_dicts.append({
                "id": getattr(e, "id", ""),
                "uid": getattr(e, "evidence_uid", "EV"),
                "source": getattr(e, "source_type", "evidence"),
                "fact": getattr(e, "observed_fact", "")
            })
        hypo_dicts = []
        for h in hypotheses:
            sup = self._parse_evidence_uids(getattr(h, "supporting_evidence_uids_json", None))
            con = self._parse_evidence_uids(getattr(h, "contradicting_evidence_uids_json", None))
            hypo_dicts.append({
                "id": getattr(h, "id", ""),
                "label": getattr(h, "category", "HYPO").upper(),
                "status": getattr(h, "status", "UNRESOLVED"),
                "supporting_uids": sup,
                "contradicting_uids": con,
            })
        if alert:
            self.studio_canvas.set_case_data(
                {"id": alert.id, "uid": f"EVT-{alert.id[:8].upper()}", "classification": alert.attack_category or "Unclassified"},
                ev_dicts,
                hypo_dicts
            )
        else:
            self.studio_canvas.set_case_data(None, ev_dicts, hypo_dicts)

        # 4. Findings Table
        findings = getattr(inv, "findings", []) or []
        self.table_findings.setRowCount(len(findings))
        for r_idx, f in enumerate(findings):
            item_uid = QTableWidgetItem(f.finding_uid)
            item_uid.setForeground(QColor("#70c9c1"))
            item_type = QTableWidgetItem(f.finding_type.replace("_", " ").title())
            item_desc = QTableWidgetItem(f.description)
            self.table_findings.setItem(r_idx, 0, item_uid)
            self.table_findings.setItem(r_idx, 1, item_type)
            self.table_findings.setItem(r_idx, 2, item_desc)

        # 5. Agents Execution Table
        trace_db = SessionLocal()
        try:
            latest_run = trace_db.query(InvestigationRun).filter(
                InvestigationRun.investigation_id == inv.id
            ).order_by(InvestigationRun.run_number.desc()).first()
            executions = trace_db.query(AgentRunExecution).filter(
                AgentRunExecution.run_id == latest_run.id
            ).order_by(AgentRunExecution.execution_order.asc()).all() if latest_run else []
        finally:
            trace_db.close()
        if not executions:
            executions = []
            for execution in (getattr(inv, "agent_executions", []) or []):
                try:
                    input_payload = json.loads(execution.input_payload_json or "{}")
                    output_payload = json.loads(execution.output_payload_json or "{}")
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
                if input_payload or (set(output_payload) - {"status", "execution_time_ms"}):
                    executions.append(execution)
        self.table_agents.setRowCount(len(executions))
        self.btn_toggle_trace.setVisible(bool(executions))
        for r_idx, ag in enumerate(executions):
            item_name = QTableWidgetItem(ag.agent_name.split(":")[-1].strip())
            st_upper = (ag.status or "NOT_STARTED").upper()
            item_st = QTableWidgetItem(st_upper)
            if st_upper in ("COMPLETED", "SUCCESS"):
                item_st.setForeground(QColor("#34d399"))
            elif st_upper in ("FAILED", "ERROR"):
                item_st.setForeground(QColor("#f87171"))
            elif st_upper == "SKIPPED":
                item_st.setForeground(QColor("#fbbf24"))
            elif st_upper == "RUNNING":
                item_st.setForeground(QColor("#38bdf8"))
            else:
                item_st.setForeground(QColor("#94a3b8"))

            self.table_agents.setItem(r_idx, 0, item_name)
            self.table_agents.setItem(r_idx, 1, item_st)

        # 6. Reviewer Notes & Dual-Tier Explanation
        reviews = getattr(inv, "reviews", []) or []
        if reviews:
            rev = reviews[0]
            flagged = json.loads(rev.unsupported_claims_flagged_json or "[]")
            flag_text = f"{len(flagged)} reviewer findings" if flagged else "No reviewer findings recorded"
            attack_score = str(rev.attack_type_score) if rev.attack_type_score is not None else "not scored"
            completeness_score = str(rev.completeness_score) if rev.completeness_score is not None else "not scored"
            self.lbl_reviewer_notes.setText(
                f"Automated review: {flag_text} · Attack score {attack_score}; completeness score {completeness_score}"
            )
        else:
            self.lbl_reviewer_notes.setText("No persisted automated reviewer findings are available.")

        if inv.summary:
            self.lbl_genai_text.setText(inv.summary)
        if alert and alert.attack_category:
            conf_str = f" ({alert.confidence:.1%} confidence)" if alert.confidence is not None else ""
            self.lbl_model_prediction.setText(f"Model prediction: {alert.attack_category}{conf_str}")
        else:
            self.lbl_model_prediction.setText("Model prediction: unrecorded")
        db = SessionLocal()
        try:
            report = db.query(IncidentReport).filter(IncidentReport.investigation_id == inv.id).first()
            limitations = report.limitations if report else None
            if limitations:
                self.lbl_limitations.setText(f"Limitations: {limitations}")
            else:
                self.lbl_limitations.setText("Limitations: Flow-level aggregate telemetry; deep PCAP packet inspection is unavailable.")
        finally:
            db.close()
        self.btn_run_agent.setEnabled(bool(inv.alert_id))
        self._load_execution_history(inv.id)

    def _on_evidence_selected(self):
        selected = self.table_evidence.selectedItems()
        if not selected:
            return
        row = self.table_evidence.currentRow()
        item = self.table_evidence.item(row, 0)
        if item:
            payload = item.data(Qt.UserRole)
            if payload:
                try:
                    parsed = json.loads(payload) if isinstance(payload, str) else payload
                    self.txt_payload.setText(json.dumps(parsed, indent=2))
                except Exception:
                    self.txt_payload.setText(str(payload))

    def _on_hypothesis_selected(self):
        selected = self.table_hypotheses.selectedItems()
        if not selected:
            return
        row = self.table_hypotheses.currentRow()
        item = self.table_hypotheses.item(row, 0)
        if item:
            data = item.data(Qt.UserRole)
            if data:
                uids = data.get("evidence", "[]")
                self.lbl_evaluation.setText(
                    f"[{data.get('status')}] {data.get('stmt')}\n"
                    f"• Empirical Rationale: {data.get('rat')}\n"
                    f"• Evaluator Rationale: {data.get('expl') or 'No evaluation explanation.'}\n"
                    f"• Citations: {uids}"
                )

    def _add_case_note(self):
        if not self.selected_inv_id:
            QMessageBox.information(self, "No Case Selected", "Select or run an investigation before adding a case note.")
            return
        from PySide6.QtWidgets import QInputDialog
        from datetime import datetime, timezone
        note, ok = QInputDialog.getMultiLineText(
            self, "Add Persistent Analyst Case Note", "Enter forensic observation / chain-of-custody note:"
        )
        if not ok or not note.strip():
            return
        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.id == self.selected_inv_id).first()
            if not inv:
                return
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            entry = f"[ANALYST NOTE · {ts}] {note.strip()}"
            inv.summary = f"{inv.summary}\n{entry}".strip() if inv.summary else entry
            db.commit()
            self._load_case_details(self.selected_inv_id)
            QMessageBox.information(self, "Case Note Saved", "Analyst note persisted to investigation dossier.")
        finally:
            db.close()

    def _run_red_blue_debate(self):
        if not self.selected_inv_id:
            QMessageBox.information(self, "No Case Selected", "Select or run an investigation before running Red/Blue Debate.")
            return
        from app.investigation.debate import AdversarialDebateEngine
        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.id == self.selected_inv_id).first()
            if not inv or not inv.alert:
                QMessageBox.information(self, "Unavailable", "Investigation alert record not found.")
                return
            ev_records = db.query(EvidenceLedgerEntry).filter(EvidenceLedgerEntry.investigation_id == inv.id).all()
            res = AdversarialDebateEngine.run_debate(inv.alert, ev_records, rounds=3)
            fp = res["final_posteriors"]
            lines = [
                f"<b>Adjudicated Winner:</b> {res['adjudicated_winner']} (Margin: {res['confidence_margin']})",
                f"<b>Final Bayesian Posteriors:</b> H1={fp['H1_malicious']:.1%} · H2={fp['H2_benign_surge']:.1%} · H3={fp['H3_config_anomaly']:.1%}<br/>",
            ]
            for tr in res["transcript"]:
                lines.append(
                    f"<b>Round {tr['round']}:</b><br/>"
                    f"• <i>Red Team:</i> {tr['red_team_argument']}<br/>"
                    f"• <i>Blue Team:</i> {tr['blue_team_rebuttal']}"
                )
            QMessageBox.information(self, "Bayesian Red/Blue Agent Debate", "<br/>".join(lines))
        finally:
            db.close()

    def _synthesize_detection_rules(self):
        if not self.selected_inv_id and not self.selected_alert_id:
            QMessageBox.information(self, "No Event Selected", "Select an event or investigation to synthesize detection rules.")
            return
        from app.investigation.rule_synthesizer import DetectionRuleSynthesizer
        db = SessionLocal()
        try:
            alert = None
            if self.selected_inv_id:
                inv = db.query(Investigation).filter(Investigation.id == self.selected_inv_id).first()
                alert = inv.alert if inv else None
            if not alert and self.selected_alert_id:
                alert = db.query(Alert).filter(Alert.id == self.selected_alert_id).first()
            if not alert:
                return
            res = DetectionRuleSynthesizer.synthesize(alert)
            QMessageBox.information(
                self,
                "Synthesized Sigma / Suricata / SOAR Playbook",
                f"<b>Suricata IDS Signature:</b><br/><code>{res['suricata_rule']}</code><br/><br/>"
                f"<b>Sigma YAML:</b><br/><pre>{res['sigma_yaml']}</pre>"
                f"<b>SOAR Playbook Steps:</b><br/>" + "<br/>".join(res["soar_playbook"]["steps"])
            )
        finally:
            db.close()

    def _override_hypothesis(self):
        if not self.selected_inv_id:
            QMessageBox.information(self, "No Case Selected", "Select or run an investigation before overriding a hypothesis.")
            return
        from PySide6.QtWidgets import QInputDialog
        db = SessionLocal()
        try:
            hyps = db.query(HypothesisRecord).filter(HypothesisRecord.investigation_id == self.selected_inv_id).all()
            if not hyps:
                QMessageBox.information(self, "No Hypotheses", "No persisted hypotheses found for this investigation.")
                return
            labels = [f"{h.category.upper()} — {h.statement[:48]} ({h.status})" for h in hyps]
            choice, ok1 = QInputDialog.getItem(self, "Analyst Hypothesis Override (1/3)", "Select Hypothesis:", labels, 0, False)
            if not ok1:
                return
            target_h = hyps[labels.index(choice)]
            new_status, ok2 = QInputDialog.getItem(
                self, "Analyst Hypothesis Override (2/3)", "Set Adjudication Status:", ["SUPPORTED", "REFUTED", "UNRESOLVED"], 0, False
            )
            if not ok2:
                return
            note, ok3 = QInputDialog.getText(self, "Analyst Hypothesis Override (3/3)", "Signed Justification Note:")
            if not ok3:
                return
            target_h.status = new_status
            if note.strip():
                target_h.rationale = f"[ANALYST OVERRIDE] {note.strip()} | {target_h.rationale or ''}".strip(" |")
            db.commit()
            self._load_case_details(self.selected_inv_id)
            QMessageBox.information(self, "Hypothesis Updated", f"{target_h.category.upper()} set to {new_status.upper()}.")
        finally:
            db.close()

    def _export_attack_layer(self):
        from PySide6.QtWidgets import QFileDialog
        from app.investigation.campaign import CampaignCorrelator
        db = SessionLocal()
        try:
            alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(200).all()
            campaigns = CampaignCorrelator.correlate_alerts(alerts)
            layer = CampaignCorrelator.export_attack_navigator_layer(campaigns)
            dest, _ = QFileDialog.getSaveFileName(
                self, "Export MITRE ATT&CK Navigator Layer", "evidenceos_attack_layer.json", "JSON Files (*.json)"
            )
            if not dest:
                return
            with open(dest, "w", encoding="utf-8") as f:
                json.dump(layer, f, indent=2)
            QMessageBox.information(
                self, "ATT&CK Layer Exported", f"Exported {len(layer['techniques'])} MITRE ATT&CK technique(s) to:\n{dest}"
            )
        finally:
            db.close()

    def _set_human_verdict(self, verdict: str):
        if not self.selected_inv_id:
            return

        verdict_display = verdict.replace("_", " ").title()
        # Prompt meaningful confirmation dialog before committing
        reply = QMessageBox.question(
            self,
            "Confirm Forensic Decision",
            f"Are you sure you want to record the official human analyst verdict as:\n\n"
            f"  '{verdict_display}'\n\n"
            f"This decision will be stored with the investigation record.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return

        notes, accepted = QInputDialog.getMultiLineText(
            self,
            "Review Rationale",
            "Optional analyst rationale (stored in the review history):",
        )
        if not accepted:
            return
        if len(notes) > 10000:
            QMessageBox.warning(self, "Rationale Too Long", "Review rationale must be 10,000 characters or fewer.")
            return

        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.id == self.selected_inv_id).first()
            if inv:
                AuditService.record_review_action(
                    db,
                    investigation_id=inv.id,
                    verdict=verdict,
                    notes=notes.strip() or None,
                    actor=f"desktop:{PlatformService.get_current_user()}",
                )
                db.commit()
                self._load_case_details(self.selected_inv_id)
                QMessageBox.information(
                    self,
                    "Decision Registered",
                    f"Investigation marked as '{verdict_display}' by analyst."
                )
        finally:
            db.close()

    def _on_enrich_threat_iocs(self):
        alert = None
        db = SessionLocal()
        try:
            if self.selected_alert_id:
                alert = db.query(Alert).filter(Alert.id == self.selected_alert_id).first()
            elif self.selected_inv_id:
                inv = db.query(Investigation).filter(Investigation.id == self.selected_inv_id).first()
                if inv and inv.alert:
                    alert = inv.alert
            if alert:
                target = alert.dst_ip or alert.src_ip
                if target and target != "—":
                    self.enrich_ioc.emit(target, self.selected_inv_id or "")
        finally:
            db.close()

    def _on_run_new_investigation(self):
        if self._active_worker is not None:
            return
        db = SessionLocal()
        try:
            target_alert_id = self.selected_alert_id
            if not target_alert_id and self.combo_cases.currentData():
                data = self.combo_cases.currentData()
                if isinstance(data, dict):
                    if data.get("type") == "alert":
                        target_alert_id = data.get("id")
                    elif data.get("type") == "investigation":
                        target_alert_id = data.get("alert_id")
                elif isinstance(data, str):
                    selected = db.query(Investigation).filter(
                        Investigation.id == data
                    ).first()
                    target_alert_id = selected.alert_id if selected else None
        finally:
            db.close()

        if not target_alert_id:
            QMessageBox.warning(
                self,
                "Select Alert",
                "Please select an alert from the Event Queue or choose an existing case from the dropdown above before starting an investigation."
            )
            return

        self.btn_run_agent.setEnabled(False)
        self.btn_run_agent.setText("Investigating...")
        self._running_alert_id = target_alert_id
        self.agent_activity.summary.setText("Starting persisted investigation workflow…")
        worker = AsyncWorker(AgentService.run_event_centric_workflow, target_alert_id)
        worker.kwargs["on_execution_event"] = worker.signals.execution_event.emit
        worker.signals.execution_event.connect(self.execution_event.emit)
        worker.signals.finished.connect(self._on_workflow_finished)
        worker.signals.error.connect(self._on_workflow_failed)
        self._active_worker = worker
        QThreadPool.globalInstance().start(worker)

    def _on_workflow_finished(self, result):
        self._active_worker = None
        self.btn_run_agent.setEnabled(True)
        self.btn_run_agent.setText("Run Investigation")
        if not result or len(result) != 3:
            self._on_workflow_failed("Investigation returned no structured result.")
            return
        _state, _report, investigation = result
        self.selected_alert_id = self._running_alert_id
        self._running_alert_id = None
        self.refresh_investigations()
        if investigation is not None:
            self.selected_inv_id = investigation.id
            self._load_case_details(investigation.id)

    def _on_workflow_failed(self, message):
        self._active_worker = None
        self._running_alert_id = None
        self.btn_run_agent.setEnabled(True)
        self.btn_run_agent.setText("Run Investigation")
        self.agent_activity.summary.setText(f"FAILED · {message}")
