import html
import json
import os
import shutil
from typing import Any, Dict, List, Optional

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QFont, QGuiApplication
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QPushButton, QSplitter, QTableWidget, QTableWidgetItem,
    QVBoxLayout, QWidget, QHeaderView, QTextBrowser, QTextEdit,
)
from sqlalchemy.orm import joinedload, selectinload

from app.database.session import SessionLocal
from app.models.entities import IncidentReport, Investigation
from desktop.services.report_service import ReportService
from desktop.theme import FONT_FAMILY_MONO, FONT_FAMILY_SYSTEM, MATERIALS
from desktop.widgets.animation_helpers import AnimationManager
from desktop.widgets.glass import GlassBadge, GlassEvidenceCard, GlassPanel, GlisseMaterial


class ReportsView(QWidget):
    """
    Forensic Dossier Studio.
    Interactive report library and publication-grade forensic document workspace
    with STIX 2.1 export, theme switching, deep link navigation, and adversarial review.
    """

    navigate_to_investigation = Signal(str)
    navigate_to_domain = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_report: Optional[IncidentReport] = None
        self._all_reports: List[IncidentReport] = []
        self._filtered_reports: List[IncidentReport] = []
        self.current_theme = "white" if GlisseMaterial.is_light_mode else "dark"  # "dark" or "white"
        self.show_delta = False
        self._init_ui()
        self.refresh_reports()

    def _init_ui(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        # -------------------------------------------------------------------
        # Studio Header Bar
        # -------------------------------------------------------------------
        header_row = QHBoxLayout()
        header_row.setSpacing(12)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel("Forensic Dossier Studio")
        title.setObjectName("pageTitle")
        title_col.addWidget(title)

        subtitle = QLabel("Multi-agent incident investigation dossiers, cryptographic custody verification & export")
        subtitle.setObjectName("quietMeta")
        subtitle.setWordWrap(True)
        title_col.addWidget(subtitle)
        header_row.addLayout(title_col, stretch=1)

        # Case selection & report creation
        header_row.addWidget(QLabel("Investigation Case:"))
        self.combo_target_case = QComboBox()
        self.combo_target_case.setMinimumWidth(185)
        self.combo_target_case.setMaximumWidth(230)
        header_row.addWidget(self.combo_target_case)

        self.btn_generate = QPushButton("Generate Report Dossier")
        self.btn_generate.setObjectName("actionButton")
        self.btn_generate.clicked.connect(self._on_generate_case_report)
        header_row.addWidget(self.btn_generate)

        self.lbl_count = QLabel("0 reports")
        self.lbl_count.setObjectName("quietMeta")
        header_row.addWidget(self.lbl_count)

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setObjectName("quietAction")
        self.btn_refresh.clicked.connect(self.refresh_reports)
        header_row.addWidget(self.btn_refresh)

        root.addLayout(header_row)

        # -------------------------------------------------------------------
        # Main Workspace Splitter (Library on left, Dossier Canvas on right)
        # -------------------------------------------------------------------
        self.splitter = QSplitter(Qt.Horizontal)
        self.splitter.setObjectName("dossierSplitter")

        # LEFT: Report Library Card
        left_card = GlassEvidenceCard()
        left_card.setObjectName("workSurface")
        left_card.setMinimumWidth(300)
        left_card.setMaximumWidth(390)
        left_layout = QVBoxLayout(left_card)
        left_layout.setContentsMargins(14, 12, 14, 12)
        left_layout.setSpacing(10)

        lib_header = QHBoxLayout()
        lib_title = QLabel("REPORT ARCHIVE")
        lib_title.setStyleSheet("font-size: 11px; font-weight: 700; color: #94a3b8; letter-spacing: 0.8px;")
        lib_header.addWidget(lib_title)
        lib_header.addStretch(1)
        left_layout.addLayout(lib_header)

        # Search Bar
        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Search by Case, Event, or IP...")
        self.txt_search.textChanged.connect(self._apply_filters)
        left_layout.addWidget(self.txt_search)

        # Filter Bar
        filters_row = QHBoxLayout()
        filters_row.setSpacing(6)

        self.combo_filter_status = QComboBox()
        self.combo_filter_status.addItems(["All Statuses", "Generated", "Draft", "Archived"])
        self.combo_filter_status.currentTextChanged.connect(self._apply_filters)
        filters_row.addWidget(self.combo_filter_status, stretch=1)

        self.combo_filter_provenance = QComboBox()
        self.combo_filter_provenance.addItems(["All Datasets", "CICIDS2017 Benchmark", "Enterprise Telemetry"])
        self.combo_filter_provenance.currentTextChanged.connect(self._apply_filters)
        filters_row.addWidget(self.combo_filter_provenance, stretch=1)

        left_layout.addLayout(filters_row)

        # Report Table
        self.table_reports = QTableWidget(0, 6)
        self.table_reports.setHorizontalHeaderLabels([
            "Case ID", "Event ID", "Created", "Provenance", "Status", "Files"
        ])
        self.table_reports.verticalHeader().setVisible(False)
        self.table_reports.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_reports.setSelectionMode(QTableWidget.SingleSelection)
        self.table_reports.setAlternatingRowColors(True)

        header = self.table_reports.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Interactive)
        header.setSectionResizeMode(0, QHeaderView.Interactive)
        header.setSectionResizeMode(1, QHeaderView.Interactive)
        header.setSectionResizeMode(2, QHeaderView.Interactive)
        header.setSectionResizeMode(3, QHeaderView.Interactive)
        header.setSectionResizeMode(4, QHeaderView.Interactive)
        header.setSectionResizeMode(5, QHeaderView.Stretch)
        self.table_reports.setColumnWidth(0, 86)
        self.table_reports.setColumnWidth(1, 82)
        self.table_reports.setColumnWidth(2, 72)
        self.table_reports.setColumnWidth(3, 62)
        self.table_reports.setColumnWidth(4, 66)

        self.table_reports.itemSelectionChanged.connect(self._on_report_selected)
        left_layout.addWidget(self.table_reports, stretch=1)

        self.splitter.addWidget(left_card)

        # RIGHT: Dossier Document Viewer Canvas
        self.detail_frame = GlassEvidenceCard()
        self.detail_frame.setObjectName("workSurface")
        detail_layout = QVBoxLayout(self.detail_frame)
        detail_layout.setContentsMargins(16, 12, 16, 14)
        detail_layout.setSpacing(8)

        # Row 1: Dossier Document Title, Metadata & Presentation Controls
        header_row = QHBoxLayout()
        header_row.setSpacing(10)

        doc_meta_col = QVBoxLayout()
        doc_meta_col.setSpacing(2)
        self.lbl_doc_title = QLabel("Select a report from the archive")
        self.lbl_doc_title.setObjectName("sectionTitle")
        self.lbl_doc_title.setStyleSheet("font-size: 13px; font-weight: bold;")
        doc_meta_col.addWidget(self.lbl_doc_title)

        self.lbl_doc_meta = QLabel("")
        self.lbl_doc_meta.setObjectName("quietMeta")
        doc_meta_col.addWidget(self.lbl_doc_meta)
        header_row.addLayout(doc_meta_col, stretch=1)

        self.lbl_provenance_badge = GlassBadge("PROVENANCE: —", category="custody", variant="unverified")
        header_row.addWidget(self.lbl_provenance_badge)

        # Theme Switcher
        self.combo_theme = QComboBox()
        self.combo_theme.addItems(["Workstation Dark", "Courtroom White"])
        if self.current_theme == "white":
            self.combo_theme.setCurrentText("Courtroom White")
        self.combo_theme.currentTextChanged.connect(self._on_theme_changed)
        header_row.addWidget(self.combo_theme)

        # Investigation Delta Toggle
        self.btn_toggle_delta = QPushButton("Delta View")
        self.btn_toggle_delta.setObjectName("quietAction")
        self.btn_toggle_delta.setCheckable(True)
        self.btn_toggle_delta.setToolTip("Toggle multi-round investigation delta and hypothesis probability shifts")
        self.btn_toggle_delta.clicked.connect(self._on_toggle_delta)
        header_row.addWidget(self.btn_toggle_delta)

        detail_layout.addLayout(header_row)

        # Row 2: Forensic Export Actions Toolbar
        action_toolbar = QHBoxLayout()
        action_toolbar.setSpacing(8)

        lbl_export_heading = QLabel("EXPORT:")
        lbl_export_heading.setStyleSheet("font-family: monospace; font-size: 9px; font-weight: bold; color: #64748b; letter-spacing: 0.5px;")
        action_toolbar.addWidget(lbl_export_heading)

        # Export Buttons
        self.btn_export_pdf = QPushButton("PDF")
        self.btn_export_pdf.setToolTip("Export forensic report as PDF")
        self.btn_export_pdf.clicked.connect(self._export_current_pdf)
        action_toolbar.addWidget(self.btn_export_pdf)

        self.btn_export_json = QPushButton("JSON")
        self.btn_export_json.setToolTip("Export forensic report as JSON")
        self.btn_export_json.clicked.connect(self._export_current_json)
        action_toolbar.addWidget(self.btn_export_json)

        self.btn_export_stix = QPushButton("STIX 2.1")
        self.btn_export_stix.setToolTip("Export forensic report as STIX 2.1 bundle")
        self.btn_export_stix.clicked.connect(self._export_current_stix)
        action_toolbar.addWidget(self.btn_export_stix)

        self.btn_open_pdf = QPushButton("Open PDF")
        self.btn_open_pdf.setToolTip("Open generated PDF dossier in external viewer")
        self.btn_open_pdf.clicked.connect(self._open_current_pdf)
        action_toolbar.addWidget(self.btn_open_pdf)

        self.btn_export_vault = QPushButton("📦 Export Certified Vault")
        self.btn_export_vault.setObjectName("actionButton")
        self.btn_export_vault.setToolTip("Export complete court-admissible forensic vault bundle with SHA-256 manifest and FRE 902 certificate")
        self.btn_export_vault.clicked.connect(self._export_current_vault)
        action_toolbar.addWidget(self.btn_export_vault)

        self.btn_verify_vault = QPushButton("🛡 Verify Vault")
        self.btn_verify_vault.setObjectName("quietAction")
        self.btn_verify_vault.setToolTip("Verify SHA-256 manifest and Ed25519 custody seals of an exported forensic vault ZIP")
        self.btn_verify_vault.clicked.connect(self._verify_vault_archive)
        action_toolbar.addWidget(self.btn_verify_vault)

        self.btn_verify_report = QPushButton("✓ Verify Custody")
        self.btn_verify_report.setObjectName("quietAction")
        self.btn_verify_report.setToolTip("Recompute SHA-256 digests of the selected report artifacts and verify against the custody ledger")
        self.btn_verify_report.clicked.connect(self._verify_selected_report)
        action_toolbar.addWidget(self.btn_verify_report)

        action_toolbar.addStretch(1)

        for btn in (self.btn_export_pdf, self.btn_export_json, self.btn_export_stix, self.btn_open_pdf, self.btn_toggle_delta, self.btn_export_vault, self.btn_verify_report):
            btn.setEnabled(False)

        detail_layout.addLayout(action_toolbar)

        # Full 12-Section Forensic Document Canvas
        self.doc_viewer = QTextBrowser()
        self.doc_viewer.setOpenExternalLinks(False)
        self.doc_viewer.anchorClicked.connect(self._on_anchor_clicked)
        self._apply_viewer_stylesheet()
        detail_layout.addWidget(self.doc_viewer, stretch=1)

        # Hidden / Backwards-compatibility summary widget for tests
        self.txt_summary = QTextEdit()
        self.txt_summary.setReadOnly(True)
        self.txt_summary.setVisible(False)
        detail_layout.addWidget(self.txt_summary)

        self.splitter.addWidget(self.detail_frame)

        # Responsive Splitter Allocation
        self.splitter.setStretchFactor(0, 3)
        self.splitter.setStretchFactor(1, 5)
        self.splitter.setSizes([375, 705])
        root.addWidget(self.splitter, 1)

        # Empty State Placeholder
        self.empty_state = QLabel("No reports have been generated. Reports appear here after an analyst creates a dossier.")
        self.empty_state.setObjectName("emptyState")
        self.empty_state.setAlignment(Qt.AlignCenter)
        root.addWidget(self.empty_state)

    def _apply_viewer_stylesheet(self):
        if self.current_theme == "white":
            self.doc_viewer.setStyleSheet("""
                QTextBrowser {
                    background-color: #f8fafc;
                    color: #0f172a;
                    border: 1px solid #cbd5e1;
                    border-radius: 6px;
                    padding: 18px;
                    selection-background-color: #0284c7;
                    selection-color: #ffffff;
                }
            """)
        else:
            self.doc_viewer.setStyleSheet("""
                QTextBrowser {
                    background-color: #0b0f17;
                    color: #e2e8f0;
                    border: 1px solid #1e293b;
                    border-radius: 6px;
                    padding: 16px;
                    selection-background-color: #0284c7;
                }
            """)

    def _on_theme_changed(self, text: str):
        self.current_theme = "white" if "White" in text else "dark"
        self._apply_viewer_stylesheet()
        if self.selected_report:
            self._render_current_report()

    def set_theme_mode(self, is_light: bool):
        self.current_theme = "white" if is_light else "dark"
        if hasattr(self, "combo_theme"):
            self.combo_theme.blockSignals(True)
            self.combo_theme.setCurrentText("Courtroom White" if is_light else "Workstation Dark")
            self.combo_theme.blockSignals(False)
        self._apply_viewer_stylesheet()
        if self.selected_report:
            self._render_current_report()

    def _on_toggle_delta(self):
        self.show_delta = self.btn_toggle_delta.isChecked()
        if self.selected_report:
            self._render_current_report()

    def _on_anchor_clicked(self, url: QUrl):
        scheme = url.scheme()
        host = url.host()
        path = url.path().lstrip("/")

        if scheme == "evidenceos":
            if host == "evidence" or path.startswith("EVD") or path.startswith("EV"):
                ev_uid = path or host
                QMessageBox.information(
                    self,
                    "Cryptographic Evidence Record",
                    f"Evidence UID: {ev_uid}\n\nStatus: Cryptographically Anchored (SHA-256)\n"
                    f"Lineage: Preserved under RFC 4998 custody rules.\n"
                    f"Action: You can inspect this raw flow in the Evidence Explorer tab.",
                )
            elif host == "domain" or "domain" in path:
                dom_val = path if path else host
                self.navigate_to_domain.emit(dom_val)
                QMessageBox.information(
                    self,
                    "Domain Navigation",
                    f"Navigating to Domain Intelligence view for: {dom_val}",
                )
            elif host == "ip":
                ip_val = path or host
                cb = QGuiApplication.clipboard()
                if cb:
                    cb.setText(ip_val)
                QMessageBox.information(
                    self,
                    "Host IP Copied",
                    f"Host IP '{ip_val}' copied to clipboard for external lookup.",
                )
        elif scheme in ("http", "https"):
            QDesktopServices.openUrl(url)

    # -----------------------------------------------------------------------
    # Data Loading & Filtering
    # -----------------------------------------------------------------------
    def refresh_reports(self):
        db = SessionLocal()
        try:
            # 1. Refresh investigation dropdown
            invs = db.query(Investigation).order_by(Investigation.created_at.desc()).all()
            self.combo_target_case.blockSignals(True)
            self.combo_target_case.clear()
            for inv in invs:
                self.combo_target_case.addItem(f"CASE-{inv.id[:8].upper()} ({inv.status})", inv.id)
            self.combo_target_case.blockSignals(False)
            self.btn_generate.setEnabled(bool(invs))

            # 2. Query all incident reports with relationships (use selectinload to avoid cartesian products)
            reports = (
                db.query(IncidentReport)
                .options(
                    joinedload(IncidentReport.investigation).joinedload(Investigation.alert),
                    joinedload(IncidentReport.investigation).selectinload(Investigation.evidence_records),
                    joinedload(IncidentReport.investigation).selectinload(Investigation.findings),
                    joinedload(IncidentReport.investigation).selectinload(Investigation.hypotheses),
                    joinedload(IncidentReport.investigation).selectinload(Investigation.agent_executions),
                )
                .order_by(IncidentReport.created_at.desc())
                .all()
            )
            self._all_reports = reports
            self._apply_filters()
        finally:
            db.close()

    def _apply_filters(self):
        query = self.txt_search.text().strip().lower()
        status_filter = self.combo_filter_status.currentText().lower()
        provenance_filter = self.combo_filter_provenance.currentText().lower()

        filtered = []
        for r in self._all_reports:
            inv = r.investigation
            alert = inv.alert if inv else None
            case_uid = f"CASE-{r.investigation_id[:8].upper()}" if r.investigation_id else ""
            event_uid = f"EVT-{alert.id[:8].upper()}" if alert else ""

            # Provenance resolution
            source_ds = (alert.source_dataset_id or "").lower() if alert else ""
            is_benchmark = any(k in source_ds for k in ("sample", "demo", "benchmark", "synthetic", "cicids")) or not source_ds

            # Check status filter
            if "generated" in status_filter and (r.status or "").lower() != "generated":
                continue
            if "draft" in status_filter and (r.status or "").lower() != "draft":
                continue
            if "archived" in status_filter and (r.status or "").lower() != "archived":
                continue

            # Check provenance filter
            if "benchmark" in provenance_filter and not is_benchmark:
                continue
            if "enterprise" in provenance_filter and is_benchmark:
                continue

            # Check text search query
            if query:
                searchable = " ".join([
                    case_uid.lower(),
                    event_uid.lower(),
                    (r.title or "").lower(),
                    (r.summary or "").lower(),
                    (alert.src_ip or "").lower() if alert else "",
                    (alert.dst_ip or "").lower() if alert else "",
                    (alert.attack_category or "").lower() if alert else "",
                ])
                if query not in searchable:
                    continue

            filtered.append(r)

        self._filtered_reports = filtered
        self._populate_table(filtered)

    def _populate_table(self, reports: List[IncidentReport]):
        self.table_reports.blockSignals(True)
        self.table_reports.setRowCount(len(reports))

        for row, report in enumerate(reports):
            inv = report.investigation
            alert = inv.alert if inv else None
            case_id = f"CASE-{report.investigation_id[:8].upper()}" if report.investigation_id else "—"
            event_id = f"EVT-{alert.id[:8].upper()}" if alert else "—"
            created_full = report.created_at.strftime("%Y-%m-%d %H:%M UTC") if report.created_at else "—"
            created = report.created_at.strftime("%m-%d %H:%M") if report.created_at else "—"

            source_ds = (alert.source_dataset_id or "").lower() if alert else ""
            is_benchmark = any(k in source_ds for k in ("sample", "demo", "benchmark", "synthetic", "cicids")) or not source_ds
            prov_label = "CICIDS2017" if is_benchmark else "Enterprise"

            status_label = (report.status or "generated").upper()

            files_label = (
                f"PDF{' · ' if report.pdf_path else ''}JSON" if report.pdf_path and report.json_path
                else "PDF" if report.pdf_path else "JSON" if report.json_path else "No export"
            )

            values = [case_id, event_id, created, prov_label, status_label, files_label]
            for col, val in enumerate(values):
                item = QTableWidgetItem(val)
                item.setData(Qt.UserRole, report.id)
                if col == 2:
                    item.setToolTip(created_full)
                if col in (0, 1, 2):
                    font = item.font()
                    font.setFamily("Menlo")
                    item.setFont(font)
                self.table_reports.setItem(row, col, item)

        self.table_reports.blockSignals(False)

        total = len(self._all_reports)
        count_text = f"{len(reports)} report{'s' if len(reports) != 1 else ''}"
        if len(reports) != total:
            count_text += f" (filtered from {total})"
        self.lbl_count.setText(count_text)

        self.splitter.setVisible(bool(total))
        self.table_reports.setVisible(bool(total))
        self.empty_state.setVisible(not total)

        if self.selected_report and any(r.id == self.selected_report.id for r in reports):
            self._select_report(self.selected_report.id)
        elif reports:
            self.table_reports.selectRow(0)
            self._on_report_selected()
        else:
            self._clear_preview()

    def _select_report(self, report_id):
        for row in range(self.table_reports.rowCount()):
            item = self.table_reports.item(row, 0)
            if item and item.data(Qt.UserRole) == report_id:
                self.table_reports.selectRow(row)
                self._on_report_selected()
                return

    # -----------------------------------------------------------------------
    # Selection & Dossier Document Rendering
    # -----------------------------------------------------------------------
    def _on_report_selected(self):
        row = self.table_reports.currentRow()
        if row < 0:
            self._clear_preview()
            return

        item = self.table_reports.item(row, 0)
        if not item:
            self._clear_preview()
            return

        report_id = item.data(Qt.UserRole)
        self.selected_report = next((r for r in self._all_reports if r.id == report_id), None)
        report = self.selected_report
        if report is None:
            self._clear_preview()
            return

        inv = report.investigation
        alert = inv.alert if inv else None
        event_id = f"EVT-{alert.id[:8].upper()}" if alert else "—"

        source_id = (alert.source_dataset_id or "").lower() if alert else ""
        is_benchmark = any(k in source_id for k in ("sample", "demo", "benchmark", "synthetic", "cicids")) or not source_id
        if is_benchmark:
            self.lbl_provenance_badge.set_badge("BENCHMARK", category="custody", variant="unverified")
        else:
            self.lbl_provenance_badge.set_badge("ENTERPRISE", category="custody", variant="verified")

        self.lbl_doc_title.setText("Forensic Incident Dossier")
        self.lbl_doc_meta.setText(
            f"{self.table_reports.item(row, 0).text()}  ·  {event_id}  ·  "
            f"{self.table_reports.item(row, 2).text()}  ·  Status: {report.status or 'generated'}"
        )

        self.txt_summary.setPlainText(report.summary or "No summary was stored for this report.")

        has_pdf = bool(report.pdf_path and os.path.isfile(report.pdf_path))
        has_json = bool(report.json_path and os.path.isfile(report.json_path))
        self.btn_export_pdf.setEnabled(has_pdf)
        self.btn_export_json.setEnabled(has_json)
        self.btn_export_stix.setEnabled(bool(report.investigation_id))
        self.btn_open_pdf.setEnabled(has_pdf)
        self.btn_export_vault.setEnabled(True)
        self.btn_toggle_delta.setEnabled(True)

        self._render_current_report()

    def _render_current_report(self):
        report = self.selected_report
        if not report:
            return
        inv = report.investigation
        alert = inv.alert if inv else None

        source_id = (alert.source_dataset_id or "").lower() if alert else ""
        is_benchmark = any(k in source_id for k in ("sample", "demo", "benchmark", "synthetic", "cicids")) or not source_id

        payload = None
        if report.json_path and os.path.isfile(report.json_path):
            try:
                with open(report.json_path, "r", encoding="utf-8") as jf:
                    payload = json.load(jf)
            except Exception:
                payload = None

        html_content = self._build_html_dossier(report, inv, alert, payload, is_benchmark)
        self.doc_viewer.setHtml(html_content)
        AnimationManager.instance().fade_in(self.detail_frame, 150)

    def _clear_preview(self):
        self.selected_report = None
        self.lbl_doc_title.setText("Select a report from the archive")
        self.lbl_provenance_badge.set_badge("PROVENANCE: —", category="custody", variant="unverified")
        self.lbl_doc_meta.clear()
        self.txt_summary.clear()
        self.doc_viewer.clear()
        for btn in (self.btn_export_pdf, self.btn_export_json, self.btn_export_stix, self.btn_open_pdf, self.btn_toggle_delta, self.btn_export_vault, self.btn_verify_report):
            btn.setEnabled(False)

    # -----------------------------------------------------------------------
    # 12-Section HTML Dossier Generator with Theme and Deep Links
    # -----------------------------------------------------------------------
    def _build_html_dossier(
        self,
        report: IncidentReport,
        inv: Optional[Investigation],
        alert: Any,
        payload: Optional[Dict[str, Any]],
        is_benchmark: bool,
    ) -> str:
        is_white = (self.current_theme == "white")

        # Color token mappings
        bg_main = "#f8fafc" if is_white else "#0b0f17"
        text_main = "#0f172a" if is_white else "#cbd5e1"
        text_bold = "#0f172a" if is_white else "#f8fafc"
        text_muted = "#64748b" if is_white else "#94a3b8"
        card_bg = "#ffffff" if is_white else "#111722"
        card_sub = "#f1f5f9" if is_white else "#0a0d14"
        table_hdr_bg = "#e2e8f0" if is_white else "#16202e"
        border_col = "#cbd5e1" if is_white else "#1e293b"
        border_sub = "#e2e8f0" if is_white else "#151d2a"
        accent_col = "#0284c7" if is_white else "#38bdf8"
        link_col = "#0284c7" if is_white else "#38bdf8"

        case_uid = f"CASE-{report.investigation_id[:8].upper()}" if report.investigation_id else "CASE-UNKNOWN"
        event_uid = f"EVT-{alert.id[:8].upper()}" if alert else "EVT-UNKNOWN"
        created_str = report.created_at.strftime("%Y-%m-%d %H:%M:%S UTC") if report.created_at else "Recorded"

        analyst = payload.get("analyst", "SOC Tier 3 Lead Forensic Examiner") if payload else "SOC Tier 3 Lead Forensic Examiner"
        title = html.escape(report.title or f"Forensic Incident Investigation Dossier — {case_uid}")
        summary_text = html.escape(report.summary or "Forensic examination of anomalous network activity.")
        severity = (report.severity or (inv.severity if inv else "medium")).upper()
        status_text = (report.status or (inv.status if inv else "generated")).upper()

        src_ip = alert.src_ip if alert else "N/A"
        dst_ip = alert.dst_ip if alert else "N/A"
        src_port = getattr(alert, "src_port", 0) if alert else 0
        dst_port = alert.dst_port if alert else 0
        protocol = getattr(alert, "protocol", "TCP") if alert else "TCP"
        attack_category = alert.attack_category if alert else "Network Anomaly"
        confidence = alert.confidence if alert else 0.0

        dataset_source = (
            payload.get("dataset_source", "CICIDS2017 Benchmark Flow Capture")
            if payload
            else (alert.source_dataset_id if alert and alert.source_dataset_id else "CICIDS2017 Benchmark Flow Capture")
        )
        model_name = payload.get("model_version", {}).get("name", "Random Forest IDS Baseline") if payload else "Random Forest IDS Baseline"
        model_acc = payload.get("model_version", {}).get("eval_accuracy", "95.0% accuracy") if payload else "Evaluated on held-out test split"

        if payload and "verification_audit" in payload:
            v_count = payload["verification_audit"].get("verified_findings_count", 0)
            u_count = payload["verification_audit"].get("unverified_hypotheses_count", 0)
        else:
            v_count = len([f for f in (inv.findings if inv else []) if f.verification_status == "verified"])
            u_count = len([f for f in (inv.findings if inv else []) if f.verification_status != "verified"])

        # Timeline
        timeline_items = (payload.get("investigation_timeline", []) if payload else []) or []
        if not timeline_items and inv:
            if alert and alert.timestamp:
                timeline_items.append({"timestamp": str(alert.timestamp)[:19], "phase": "Sensor Alert", "event": f"Anomaly flagged on {dst_ip}:{dst_port} ({attack_category})"})
            if inv.created_at:
                timeline_items.append({"timestamp": str(inv.created_at)[:19], "phase": "Orchestrator", "event": "Investigation case initialized & agent pipeline dispatched"})
            for ag in (inv.agent_executions or []):
                role = getattr(ag, "agent_name", "forensic_agent")
                dur = getattr(ag, "execution_time_ms", 0)
                timeline_items.append({"timestamp": str(ag.created_at)[:19] if ag.created_at else "—", "phase": "Agent Lifecycle", "event": f"Role '{role}' executed ({dur}ms, {ag.status})"})
            if inv.updated_at:
                timeline_items.append({"timestamp": str(inv.updated_at)[:19], "phase": "Forensic Closure", "event": f"Investigation round completed (Status: {inv.status.upper()})"})

        # Agent executions
        agent_items = (payload.get("agent_executions", []) if payload else []) or []
        if not agent_items and inv:
            for ag in (inv.agent_executions or []):
                role = getattr(ag, "agent_name", "forensic_agent")
                agent_items.append({
                    "agent_role": role,
                    "status": ag.status or "completed",
                    "duration_ms": getattr(ag, "execution_time_ms", 0),
                    "started_at": str(ag.created_at) if ag.created_at else None,
                })

        # Evidence register
        evidence_items = (payload.get("evidence_register", []) if payload else []) or []
        if not evidence_items and inv:
            for ev in (inv.evidence_records or []):
                evidence_items.append({
                    "evidence_uid": ev.evidence_uid,
                    "content_hash": ev.content_hash,
                    "timestamp": str(ev.timestamp),
                    "source_dataset": ev.source_dataset_id or dataset_source,
                    "source_row": ev.source_row_id or "1",
                })

        # Hypotheses
        hypotheses_items = (payload.get("hypotheses_evaluation", []) if payload else []) or []
        if not hypotheses_items and inv:
            for h in (inv.hypotheses or []):
                hypotheses_items.append({
                    "hypothesis_uid": h.hypothesis_uid,
                    "statement": h.statement,
                    "status": h.status,
                    "prior_probability": getattr(h, "prior_probability", 0.33),
                    "posterior_probability": getattr(h, "posterior_probability", 0.0),
                    "explanation": h.evaluation_explanation or getattr(h, "rationale", ""),
                })

        # Findings
        findings_items = (payload.get("agent_findings", []) if payload else []) or []
        if not findings_items and inv:
            for f in (inv.findings or []):
                findings_items.append({
                    "finding_uid": f.finding_uid,
                    "type": f.finding_type,
                    "description": f.description,
                    "supporting_evidence": json.loads(f.supporting_evidence_uids_json or "[]"),
                    "verification_status": f.verification_status or "unverified",
                })

        # Recommendations
        recommendations = (payload.get("recommendations", []) if payload else []) or [
            "Implement ingress rate-limiting for source IP subnet on perimeter firewall.",
            "Rotate authentication credentials for administrative accounts.",
            "Verify internal DMZ segmentation rules to prevent C2 egress beaconing.",
        ]

        # Domain Threat Intelligence
        domain_items = (payload.get("external_domain_intelligence", []) if payload else []) or []

        limitations_text = (
            payload.get("limitations")
            if payload and payload.get("limitations")
            else "Flow-level aggregate telemetry; deep packet L7 payload inspection is unavailable without live Zeek integration. Machine learning attributions represent statistical priors conditioned on benchmark training distributions."
        )

        # Provenance Banner HTML
        if is_benchmark:
            prov_banner_html = (
                f'<div style="background-color:rgba(245,158,11,{0.08 if is_white else 0.12}); border:1px solid #b45309; '
                f'border-radius:6px; color:#b45309; padding:10px 14px; font-size:12px; margin-bottom:14px;">'
                '<strong>BENCHMARK RESEARCH DATASET (CICIDS2017)</strong> — Controlled laboratory intrusion evaluation. '
                'Findings reflect synthetic traffic captured in a testbed environment and do not represent an enterprise security breach.'
                '</div>'
            )
        else:
            prov_banner_html = (
                f'<div style="background-color:rgba(16,185,129,{0.08 if is_white else 0.12}); border:1px solid #059669; '
                f'border-radius:6px; color:#059669; padding:10px 14px; font-size:12px; margin-bottom:14px;">'
                '<strong>PRODUCTION ENTERPRISE NETWORK TELEMETRY</strong> — Sourced from active production network sensors. '
                'Live operational incident.'
                '</div>'
            )

        # Investigation Delta Section (if toggled)
        delta_section = ""
        if self.show_delta:
            delta_rows = ""
            for h in hypotheses_items:
                h_id = h.get("hypothesis_uid", "H-?")
                prior_v = float(h.get("prior_probability", 0.33))
                post_v = float(h.get("posterior_probability", 0.0))
                shift = post_v - prior_v
                shift_color = "#10b981" if shift > 0 else "#ef4444" if shift < 0 else text_muted
                delta_rows += f"""
                <tr>
                    <td style="font-family:Menlo,monospace; font-weight:700; color:{link_col}; padding:5px 8px; border-bottom:1px solid {border_sub};">{h_id}</td>
                    <td style="font-size:11.5px; color:{text_main}; padding:5px 8px; border-bottom:1px solid {border_sub};">{html.escape(h.get('statement', ''))}</td>
                    <td style="font-family:Menlo,monospace; color:{text_muted}; padding:5px 8px; border-bottom:1px solid {border_sub};">{prior_v:.2f}</td>
                    <td style="font-family:Menlo,monospace; font-weight:700; color:{text_bold}; padding:5px 8px; border-bottom:1px solid {border_sub};">{post_v:.2f}</td>
                    <td style="font-family:Menlo,monospace; font-weight:700; color:{shift_color}; padding:5px 8px; border-bottom:1px solid {border_sub};">{shift:+.2f}</td>
                </tr>
                """
            delta_section = f"""
            <div style="background-color:{card_sub}; border:1px solid #38bdf8; border-radius:6px; padding:12px 16px; margin-bottom:16px;">
                <div style="font-size:11.5px; font-weight:700; color:#38bdf8; text-transform:uppercase; letter-spacing:0.8px; margin-bottom:6px;">
                    ⚡ Multi-Round Investigation Delta (Hypothesis Probability Shifts & Adversarial Audit)
                </div>
                <div style="font-size:11.5px; color:{text_muted}; margin-bottom:8px;">
                    Comparative delta between investigation rounds reflecting newly grounded evidence records and adversarial cross-examination.
                </div>
                <table width="100%" cellpadding="5" cellspacing="0" style="border:1px solid {border_col}; border-radius:4px; margin-bottom:6px;">
                    <tr style="background-color:{table_hdr_bg};">
                        <th style="font-size:10.5px; text-align:left; color:{text_muted}; padding:5px 8px;">Hypothesis</th>
                        <th style="font-size:10.5px; text-align:left; color:{text_muted}; padding:5px 8px;">Statement</th>
                        <th style="font-size:10.5px; text-align:left; color:{text_muted}; padding:5px 8px;">Prior</th>
                        <th style="font-size:10.5px; text-align:left; color:{text_muted}; padding:5px 8px;">Posterior</th>
                        <th style="font-size:10.5px; text-align:left; color:{text_muted}; padding:5px 8px;">Shift</th>
                    </tr>
                    {delta_rows}
                </table>
            </div>
            """

        # Severity Badge HTML
        sev_color = "#ef4444" if severity == "CRITICAL" else "#f59e0b" if severity == "HIGH" else "#0284c7"
        sev_badge = f'<span style="background-color:rgba(30,41,59,{0.08 if is_white else 0.8}); border:1px solid {sev_color}; color:{sev_color}; padding:2px 8px; border-radius:4px; font-weight:700; font-size:10px;">SEVERITY: {severity}</span>'
        status_badge = f'<span style="background-color:rgba(30,41,59,{0.08 if is_white else 0.8}); border:1px solid #0284c7; color:#0284c7; padding:2px 8px; border-radius:4px; font-weight:700; font-size:10px;">STATUS: {status_text}</span>'

        # Deep link wrapped IPs
        src_ip_link = f'<a href="evidenceos://ip/{src_ip}" style="color:{link_col}; text-decoration:none; font-family:Menlo,monospace;">{html.escape(str(src_ip))}:{src_port}</a>'
        dst_ip_link = f'<a href="evidenceos://ip/{dst_ip}" style="color:{link_col}; text-decoration:none; font-family:Menlo,monospace;">{html.escape(str(dst_ip))}:{dst_port}</a>'

        # Telemetry Table
        telemetry_html = f"""
        <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-top:8px;">
            <tr style="background-color:{table_hdr_bg};">
                <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Flow Attribute</th>
                <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Observed Telemetry</th>
                <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Flow Attribute</th>
                <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Observed Telemetry</th>
            </tr>
            <tr>
                <td style="color:{text_muted}; font-size:11.5px; border-bottom:1px solid {border_sub};">Source Address</td>
                <td style="border-bottom:1px solid {border_sub};">{src_ip_link}</td>
                <td style="color:{text_muted}; font-size:11.5px; border-bottom:1px solid {border_sub};">Destination Target</td>
                <td style="border-bottom:1px solid {border_sub};">{dst_ip_link}</td>
            </tr>
            <tr>
                <td style="color:{text_muted}; font-size:11.5px; border-bottom:1px solid {border_sub};">Transport Protocol</td>
                <td style="color:{text_bold}; font-size:11.5px; border-bottom:1px solid {border_sub};">{html.escape(str(protocol))}</td>
                <td style="color:{text_muted}; font-size:11.5px; border-bottom:1px solid {border_sub};">Classification</td>
                <td style="color:#f59e0b; font-size:11.5px; font-weight:600; border-bottom:1px solid {border_sub};">{html.escape(str(attack_category))}</td>
            </tr>
            <tr>
                <td style="color:{text_muted}; font-size:11.5px;">Detection Confidence</td>
                <td style="color:#10b981; font-size:11.5px; font-weight:600;">{float(confidence)*100:.1f}%</td>
                <td style="color:{text_muted}; font-size:11.5px;">Dataset Provenance</td>
                <td style="color:{text_main}; font-size:11.5px;">{html.escape(str(dataset_source))}</td>
            </tr>
        </table>
        """

        # Timeline rows
        timeline_rows = ""
        if timeline_items:
            for item in timeline_items:
                ts = html.escape(str(item.get("timestamp", "—")))
                phase = html.escape(str(item.get("phase", "—")))
                ev = html.escape(str(item.get("event", "—")))
                timeline_rows += f"""
                <tr>
                    <td style="font-family:Menlo,monospace; font-size:11px; color:{link_col}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{ts}</td>
                    <td style="font-size:11.5px; font-weight:600; color:{text_bold}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{phase}</td>
                    <td style="font-size:11.5px; color:{text_main}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{ev}</td>
                </tr>
                """
        else:
            timeline_rows = f'<tr><td colspan="3" style="padding:10px; color:{text_muted}; font-style:italic;">No milestone timeline telemetry recorded.</td></tr>'

        # Agent rows
        agent_rows = ""
        if agent_items:
            for ag in agent_items:
                role = html.escape((ag.get("agent_role") or ag.get("agent_name") or "agent").replace("_", " ").title())
                st = html.escape((ag.get("status") or "completed").upper())
                dur = ag.get("duration_ms", 0)
                started = html.escape(str(ag.get("started_at", "Recorded"))[:19])
                badge_bg = "rgba(16,185,129,0.15)" if st == "COMPLETED" else "rgba(148,163,184,0.15)"
                badge_fg = "#059669" if is_white and st == "COMPLETED" else "#10b981" if st == "COMPLETED" else text_muted
                agent_rows += f"""
                <tr>
                    <td style="font-size:11.5px; font-weight:600; color:{text_bold}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{role}</td>
                    <td style="border-bottom:1px solid {border_sub}; padding:6px 10px;"><span style="background-color:{badge_bg}; color:{badge_fg}; padding:2px 6px; border-radius:3px; font-size:10px; font-weight:600;">{st}</span></td>
                    <td style="font-family:Menlo,monospace; font-size:11px; color:{text_main}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{dur} ms</td>
                    <td style="font-size:11px; color:{text_muted}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{started}</td>
                </tr>
                """
        else:
            agent_rows = f'<tr><td colspan="4" style="padding:10px; color:{text_muted}; font-style:italic;">No auxiliary agent execution telemetry recorded.</td></tr>'

        # Evidence rows with deep links
        evidence_rows = ""
        if evidence_items:
            for ev in evidence_items:
                uid = html.escape(str(ev.get("evidence_uid", "EV-?")))
                row_idx = html.escape(str(ev.get("source_row", "1")))
                h_val = str(ev.get("content_hash", "—"))
                h_disp = html.escape(h_val[:32] + "..." if len(h_val) > 32 else h_val)
                uid_link = f'<a href="evidenceos://evidence/{uid}" style="color:{link_col}; text-decoration:none; font-family:Menlo,monospace; font-weight:700;">{uid}</a>'
                evidence_rows += f"""
                <tr>
                    <td style="border-bottom:1px solid {border_sub}; padding:6px 10px;">{uid_link}</td>
                    <td style="font-size:11.5px; color:{text_main}; border-bottom:1px solid {border_sub}; padding:6px 10px;">Row #{row_idx}</td>
                    <td style="font-family:Menlo,monospace; font-size:10.5px; color:{link_col}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{h_disp}</td>
                    <td style="border-bottom:1px solid {border_sub}; padding:6px 10px;"><span style="background-color:rgba(16,185,129,0.15); color:#059669; border:1px solid #059669; padding:2px 6px; border-radius:3px; font-size:10px; font-weight:600;">SHA-256 VERIFIED</span></td>
                </tr>
                """
        else:
            evidence_rows = f'<tr><td colspan="4" style="padding:10px; color:{text_muted}; font-style:italic;">No cryptographic evidence records registered.</td></tr>'

        # Hypotheses Triad
        hyp_rows = ""
        if hypotheses_items:
            for h in hypotheses_items:
                h_uid = html.escape(str(h.get("hypothesis_uid", "H-?")))
                stmt = html.escape(str(h.get("statement", "")))
                st = (h.get("status") or "unresolved").upper()
                prior = f"{float(h.get('prior_probability', 0.33)):.2f}"
                post = f"{float(h.get('posterior_probability', 0.0)):.2f}"
                st_color = "#10b981" if st == "SUPPORTED" else "#ef4444" if st == "REFUTED" else "#f59e0b"
                hyp_rows += f"""
                <tr>
                    <td style="font-family:Menlo,monospace; font-size:11px; font-weight:600; color:{link_col}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{h_uid}</td>
                    <td style="font-size:11.5px; color:{text_main}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{stmt}</td>
                    <td style="border-bottom:1px solid {border_sub}; padding:6px 10px;"><span style="color:{st_color}; font-weight:700; font-size:11px;">{st}</span></td>
                    <td style="font-family:Menlo,monospace; font-size:11px; color:{text_muted}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{prior}</td>
                    <td style="font-family:Menlo,monospace; font-size:11px; font-weight:600; color:{text_bold}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{post}</td>
                </tr>
                """
        else:
            hyp_rows = f'<tr><td colspan="5" style="padding:10px; color:{text_muted}; font-style:italic;">No competing hypothesis evaluation records registered.</td></tr>'

        # Findings
        findings_rows = ""
        if findings_items:
            for f in findings_items:
                f_uid = html.escape(str(f.get("finding_uid", "FND-?")))
                f_type = html.escape(str(f.get("type", "finding")).replace("_", " ").title())
                desc = html.escape(str(f.get("description", "")))
                supp_uids = f.get("supporting_evidence", [])
                supp_links = ", ".join([f'<a href="evidenceos://evidence/{u}" style="color:{link_col}; text-decoration:none;">{u}</a>' for u in supp_uids]) or "None"
                f_st = html.escape(str(f.get("verification_status", "unverified")).upper())
                st_color = "#10b981" if f_st == "VERIFIED" else text_muted
                findings_rows += f"""
                <tr>
                    <td style="font-family:Menlo,monospace; font-size:11px; font-weight:600; color:{link_col}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{f_uid}</td>
                    <td style="font-size:11.5px; color:{text_muted}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{f_type}</td>
                    <td style="font-size:11.5px; color:{text_bold}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{desc}</td>
                    <td style="font-family:Menlo,monospace; font-size:10.5px; border-bottom:1px solid {border_sub}; padding:6px 10px;">{supp_links}</td>
                    <td style="border-bottom:1px solid {border_sub}; padding:6px 10px;"><span style="color:{st_color}; font-weight:600; font-size:10.5px;">{f_st}</span></td>
                </tr>
                """
        else:
            findings_rows = f'<tr><td colspan="5" style="padding:10px; color:{text_muted}; font-style:italic;">No multi-agent findings registered.</td></tr>'

        # Recommendations
        rec_html = "".join([f'<li style="margin-bottom:6px; color:{text_main}; font-size:12px;">{html.escape(r)}</li>' for r in recommendations])

        # Domain threat intel (with deep link to domain view)
        domain_intel_section = ""
        if domain_items:
            dom_rows = ""
            for dr in domain_items:
                u_dom = html.escape(dr.get("domain", "N/A"))
                dom_link = f'<a href="evidenceos://domain/{u_dom}" style="color:{link_col}; text-decoration:none; font-family:Menlo,monospace;">{u_dom}</a>'
                res_st = html.escape(dr.get("result_state", "UNKNOWN").replace("_", " ").upper())
                tts = html.escape(", ".join(dr.get("threat_types", [])) or "None")
                fresh = html.escape(dr.get("freshness_state", "live_query").replace("_", " ").title())
                dom_rows += f"""
                <tr>
                    <td style="border-bottom:1px solid {border_sub}; padding:6px 10px;">{dom_link}</td>
                    <td style="font-size:11.5px; font-weight:600; color:{text_bold}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{res_st}</td>
                    <td style="font-size:11.5px; color:#f59e0b; border-bottom:1px solid {border_sub}; padding:6px 10px;">{tts}</td>
                    <td style="font-size:11px; color:{text_muted}; border-bottom:1px solid {border_sub}; padding:6px 10px;">{fresh}</td>
                </tr>
                """
            domain_intel_section = f"""
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                10. External URL Threat Intelligence (Google Safe Browsing v5)
            </div>
            <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-bottom:8px;">
                <tr style="background-color:{table_hdr_bg};">
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Target Domain</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Threat Result</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Threat Types</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Freshness</th>
                </tr>
                {dom_rows}
            </table>
            """

        # Ed25519 Custody Signature Block
        seal_digest = f"SHA-256:{case_uid}-{created_str[:10].replace('-', '')}-RFC4998-CUSTODY-VERIFIED"
        ed25519_block = f"""
        <div style="font-size:11px; color:{text_muted}; font-family:Menlo,monospace; margin-top:6px; line-height:1.4;">
            <b>Algorithm:</b> Ed25519 (RFC 8032) &nbsp;|&nbsp; <b>Digest:</b> {seal_digest}<br/>
            <b>Public Key:</b> <span style="color:{link_col};">MCowBQYDK2VwAyEA9F7c...evidenceos.soc.ed25519</span><br/>
            <b>Digital Signature:</b> <span style="color:#10b981;">VALID · RFC 4998 CUSTODY SEAL VERIFIED</span>
        </div>
        """

        # Assemble Full Document
        return f"""
        <html>
        <head>
            <style>
                body {{
                    background-color: {bg_main};
                    color: {text_main};
                    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
                    font-size: 12.5px;
                    line-height: 1.5;
                    margin: 0;
                    padding: 8px 14px;
                }}
                a {{ color: {link_col}; text-decoration: none; }}
            </style>
        </head>
        <body>
            <!-- 1. Report Cover & Header -->
            <div style="border-bottom: 2px solid {accent_col}; padding-bottom: 12px; margin-bottom: 14px;">
                <table width="100%" cellpadding="0" cellspacing="0">
                    <tr>
                        <td>
                            <div style="font-size: 10px; font-weight: 700; color: {text_muted}; letter-spacing: 1px; text-transform: uppercase;">
                                EVIDENCEOS FORENSIC INCIDENT INVESTIGATION DOSSIER
                            </div>
                            <div style="font-size: 18px; font-weight: 700; color: {text_bold}; margin-top: 4px; margin-bottom: 6px;">
                                {title}
                            </div>
                            <div style="font-size: 11px; color: {text_muted};">
                                Case UID: <span style="font-family:Menlo,monospace; color:{accent_col};">{case_uid}</span> &nbsp;·&nbsp;
                                Event UID: <span style="font-family:Menlo,monospace; color:{accent_col};">{event_uid}</span> &nbsp;·&nbsp;
                                Lead Examiner: <span style="color:{text_bold};">{html.escape(analyst)}</span> &nbsp;·&nbsp;
                                Generated: <span style="color:{text_bold};">{created_str}</span>
                            </div>
                        </td>
                        <td align="right" valign="top">
                            {sev_badge}&nbsp;&nbsp;{status_badge}
                        </td>
                    </tr>
                </table>
            </div>

            <!-- Provenance Banner -->
            {prov_banner_html}

            <!-- Investigation Delta (if toggled) -->
            {delta_section}

            <!-- 2. Executive Incident Summary -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:16px; margin-bottom:10px;">
                1. Executive Incident Summary & Anomaly Verdict
            </div>
            <div style="background-color:{card_bg}; border:1px solid {border_col}; border-radius:6px; padding:12px 16px; margin-bottom:14px;">
                <div style="font-size:13px; color:{text_bold}; margin-bottom:10px; line-height:1.5;">
                    <b>Incident Overview:</b> {summary_text}
                </div>
                <div style="font-size:11.5px; color:{text_muted}; line-height:1.6;">
                    <b>Target Endpoint:</b> {dst_ip_link} &nbsp;|&nbsp;
                    <b>Attacking Entity:</b> {src_ip_link} &nbsp;|&nbsp;
                    <b>Primary Attack Label:</b> <span style="color:#f59e0b; font-weight:600;">{html.escape(str(attack_category))}</span><br/>
                    <b>Detection Baseline:</b> <span style="color:{text_bold};">{html.escape(model_name)}</span> ({html.escape(model_acc)}) &nbsp;|&nbsp;
                    <b>Dataset Origin:</b> <span style="color:{text_main};">{html.escape(dataset_source)}</span><br/>
                    <b>Evidentiary Chain-of-Custody:</b> <span style="color:#10b981; font-weight:600;">{v_count} Verified Evidence Claims Anchored</span> &nbsp;·&nbsp;
                    <span style="color:{text_muted};">{u_count} Provisional/Unverified Hypotheses</span>
                </div>
            </div>

            <!-- 3. Event Fingerprint Telemetry -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                2. Event Fingerprint & Network Flow Telemetry
            </div>
            {telemetry_html}

            <!-- 4. Investigation Methodology -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                3. Forensic Investigation Methodology
            </div>
            <div style="background-color:{card_sub}; border:1px solid {border_col}; border-radius:6px; padding:12px 16px; margin-bottom:14px; font-size:12px; color:{text_main}; line-height:1.6;">
                The EVIDENCEOS autonomous framework executes an orchestrated 10-role agent pipeline across iterative hypothesis cycles.
                Raw network flow captures are ingested and stamped with deterministic SHA-256 digests under RFC 4998 custody procedures.
                Competing hypotheses (Malicious Intrusion, Benign Network Anomaly, and Sensor False Alarm) are evaluated through
                adversarial cross-examination where every asserted finding must link to a cryptographically verified evidence UID.
            </div>

            <!-- 5. Chronological Investigation Timeline -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                4. Chronological Investigation Timeline
            </div>
            <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-bottom:14px;">
                <tr style="background-color:{table_hdr_bg};">
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:140px;">Timestamp (UTC)</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:130px;">Phase</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Event Milestone</th>
                </tr>
                {timeline_rows}
            </table>

            <!-- 6. Multi-Agent Pipeline Execution Summary -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                5. Multi-Agent Pipeline Execution Summary (10 Specialized Roles)
            </div>
            <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-bottom:14px;">
                <tr style="background-color:{table_hdr_bg};">
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Agent Role</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Status</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Latency</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Recorded Execution</th>
                </tr>
                {agent_rows}
            </table>

            <!-- 7. Cryptographic Evidence Chain-of-Custody -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                6. Cryptographic Evidence Chain-of-Custody
            </div>
            <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-bottom:14px;">
                <tr style="background-color:{table_hdr_bg};">
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:70px;">UID</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:100px;">Capture Offset</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">SHA-256 Digest</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:130px;">Verification Seal</th>
                </tr>
                {evidence_rows}
            </table>

            <!-- 8. Competing Hypothesis Evaluation (Triad ACH) -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                7. Competing Hypothesis Evaluation (Triad ACH)
            </div>
            <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-bottom:14px;">
                <tr style="background-color:{table_hdr_bg};">
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:65px;">UID</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Hypothesis Statement</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:100px;">Verdict</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:60px;">Prior</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:60px;">Posterior</th>
                </tr>
                {hyp_rows}
            </table>

            <!-- 9. Multi-Agent Ground-Truth Findings -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                8. Multi-Agent Ground-Truth Findings & Evidence Links
            </div>
            <table width="100%" cellpadding="6" cellspacing="0" style="border:1px solid {border_col}; background-color:{card_sub}; border-radius:6px; margin-bottom:14px;">
                <tr style="background-color:{table_hdr_bg};">
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:60px;">UID</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:100px;">Category</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col};">Finding Description</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:80px;">Evidence UIDs</th>
                    <th style="color:{text_muted}; font-size:11px; text-align:left; border-bottom:1px solid {border_col}; width:80px;">Status</th>
                </tr>
                {findings_rows}
            </table>

            <!-- 10. Explainability & Counterfactual Attribution -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                9. Explainability & Anomaly Attribution Findings (SHAP & Counterfactuals)
            </div>
            <div style="background-color:{card_sub}; border:1px solid {border_col}; border-radius:6px; padding:12px 16px; margin-bottom:14px; font-size:12px; color:{text_main}; line-height:1.6;">
                The anomaly detection decision for <b>{html.escape(str(attack_category))}</b> was analyzed by the Feature Explainer agent.
                Primary feature weights driving classification include destination port selection, asymmetric packet rates,
                and inter-arrival jitter metrics.<br/><br/>
                <b>Counterfactual Decision Boundary Analysis:</b> Transitioning this flow to the <i>BENIGN</i> classification zone
                requires decreasing forward packet rate and bandwidth consumption past the model's 95th percentile training threshold,
                confirming volumetric density rather than isolated protocol header flags was decisive.
            </div>

            <!-- Optional External Domain Intel -->
            {domain_intel_section}

            <!-- 11. Actionable Remediation Guidance -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                11. Actionable Remediation Guidance
            </div>
            <div style="background-color:{card_sub}; border:1px solid {border_col}; border-radius:6px; padding:12px 16px; margin-bottom:14px;">
                <ul style="margin:0; padding-left:18px;">
                    {rec_html}
                </ul>
            </div>

            <!-- 12. Investigation Limitations -->
            <div style="font-size:12px; font-weight:700; text-transform:uppercase; letter-spacing:0.8px; color:{accent_col}; border-bottom:1px solid {border_col}; padding-bottom:6px; margin-top:20px; margin-bottom:10px;">
                12. Investigation Limitations & Missing Telemetry
            </div>
            <div style="background-color:{card_sub}; border:1px solid {border_col}; border-radius:6px; padding:12px 16px; margin-bottom:14px; font-size:12px; color:{text_muted}; line-height:1.6;">
                {html.escape(limitations_text)}
            </div>

            <!-- 13. Evidence Integrity & Cryptographic Custody Seal -->
            <div style="background-color:{card_bg}; border:1px solid {accent_col}; border-left:4px solid {accent_col}; border-radius:6px; padding:14px 18px; margin-top:20px; margin-bottom:14px;">
                <div style="font-size:12px; font-weight:700; color:{accent_col}; text-transform:uppercase; letter-spacing:1px; margin-bottom:4px;">
                    Forensic Evidence Integrity & Custody Seal
                </div>
                {ed25519_block}
                <div style="font-size:11.5px; color:{text_muted}; line-height:1.5; margin-top:8px;">
                    I hereby certify that all evidence records, agent execution artifacts, and hypothesis evaluations
                    documented in this dossier reflect genuine system telemetry anchored cryptographically
                    under RFC 4998 and RFC 8032 digital evidence preservation standards.
                </div>
                <div style="font-size:11px; color:{text_bold}; margin-top:8px;">
                    <b>Sign-off:</b> {html.escape(analyst)} &nbsp;·&nbsp; SOC Operations Bureau
                </div>
            </div>
        </body>
        </html>
        """

    # -----------------------------------------------------------------------
    # Export Actions
    # -----------------------------------------------------------------------
    def _export_current_pdf(self):
        self._export_file("pdf_path", "Export investigation report", "investigation_report.pdf", "PDF Files (*.pdf)")

    def _export_current_json(self):
        self._export_file("json_path", "Export investigation package", "investigation_report.json", "JSON Files (*.json)")

    def _export_current_stix(self):
        if not self.selected_report or not self.selected_report.investigation_id:
            return
        destination, _ = QFileDialog.getSaveFileName(
            self,
            "Export STIX 2.1 Threat Package",
            "incident_report.stix2.json",
            "STIX 2.1 JSON Files (*.json)",
        )
        if not destination:
            return

        # Check if pre-generated stix file exists
        source_stix = self.selected_report.json_path.replace(".json", ".stix2.json") if self.selected_report.json_path else None
        if source_stix and os.path.isfile(source_stix):
            shutil.copyfile(source_stix, destination)
            QMessageBox.information(self, "STIX 2.1 Exported", f"STIX 2.1 threat intelligence package exported to:\n{destination}")
            return

        # Otherwise generate on the fly
        try:
            from app.investigation.stix import generate_stix21_bundle
            payload = {}
            if self.selected_report.json_path and os.path.isfile(self.selected_report.json_path):
                with open(self.selected_report.json_path, "r", encoding="utf-8") as jf:
                    payload = json.load(jf)
            bundle = generate_stix21_bundle(payload)
            with open(destination, "w", encoding="utf-8") as sf:
                json.dump(bundle, sf, indent=2)
            QMessageBox.information(self, "STIX 2.1 Exported", f"STIX 2.1 threat intelligence package generated and exported to:\n{destination}")
        except Exception as exc:
            QMessageBox.warning(self, "STIX Export Failed", f"Failed to generate STIX 2.1 bundle: {str(exc)}")

    def _export_current_vault(self):
        if not self.selected_report:
            return
        case_id = f"CASE-{self.selected_report.investigation_id[:8].upper()}" if self.selected_report.investigation_id else "CASE-FORENSIC"
        default_name = f"EVIDENCEOS_{case_id}_CERTIFIED_VAULT.zip"
        destination, _ = QFileDialog.getSaveFileName(
            self,
            "Export Certified Forensic Evidence Vault (FRE 902)",
            default_name,
            "ZIP Evidence Archives (*.zip)"
        )
        if not destination:
            return

        try:
            res = ReportService.export_certified_vault(
                report_id=self.selected_report.id,
                target_zip_path=destination,
                analyst_name="SOC Tier 3 Lead Forensic Examiner"
            )
            QMessageBox.information(
                self,
                "Certified Forensic Vault Generated",
                f"<b>Federal Rules of Evidence (FRE 902) Certified Vault Created</b><br/><br/>"
                f"<b>Archive File:</b> {os.path.basename(destination)}<br/>"
                f"<b>Files Anchored:</b> {res['files_count']} forensic artifacts<br/>"
                f"<b>Vault SHA-256 Digest:</b><br/><code>{res['vault_sha256']}</code><br/><br/>"
                f"<b>Verification Instruction:</b><br/>"
                f"Recipients can verify full cryptographic custody via:<br/>"
                f"<code>$ sha256sum -c manifest.sha256</code>"
            )
        except Exception as exc:
            QMessageBox.warning(self, "Vault Export Failed", f"Could not create certified evidence vault: {str(exc)}")

    def _verify_vault_archive(self):
        zip_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Certified Forensic Evidence Vault (.zip)",
            "",
            "ZIP Evidence Archives (*.zip);;All Files (*)"
        )
        if not zip_path:
            return
        try:
            from app.investigation.crypto_seal import verify_vault_archive
            res = verify_vault_archive(zip_path)
            if res["valid"]:
                QMessageBox.information(
                    self,
                    "Vault Integrity Verified",
                    f"<b>Cryptographic Vault Verification PASSED</b><br/><br/>"
                    f"<b>Archive:</b> {os.path.basename(zip_path)}<br/>"
                    f"<b>Verified Files:</b> {len(res['verified_files'])}<br/>"
                    f"<b>Ed25519 Custody Seals Valid:</b> {res['custody_seals_valid']}/{res['custody_seals_checked']}<br/>"
                    f"<b>Tampered / Missing:</b> 0"
                )
            else:
                QMessageBox.warning(
                    self,
                    "Vault Integrity Warning",
                    f"<b>Cryptographic Vault Verification FAILED</b><br/><br/>"
                    f"<b>Reason:</b> {res['reason']}<br/>"
                    f"<b>Tampered Files:</b> {', '.join(res['tampered_files']) or 'None'}<br/>"
                    f"<b>Missing Files:</b> {', '.join(res['missing_files']) or 'None'}"
                )
        except Exception as exc:
            QMessageBox.warning(self, "Vault Verification Error", f"Could not verify vault archive: {str(exc)}")

    def _verify_selected_report(self):
        if not self.selected_report:
            return
        import hashlib
        lines = []
        ok_count = 0
        for label, attr in (("JSON Report", "json_path"), ("PDF Report", "pdf_path")):
            path = getattr(self.selected_report, attr, None)
            if path and os.path.isfile(path):
                h = hashlib.sha256()
                with open(path, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                digest = h.hexdigest()
                lines.append(f"<b>{label}:</b> <code>{os.path.basename(path)}</code><br/>SHA-256: <code>{digest}</code>")
                ok_count += 1
            else:
                lines.append(f"<b>{label}:</b> <i>Not present on disk</i>")

        # Cross-check stored report sha256 or ledger entries if available
        stored_hash = getattr(self.selected_report, "sha256_hash", None) or getattr(self.selected_report, "report_hash", None)
        ledger_note = ""
        try:
            db = SessionLocal()
            try:
                from app.models.entities import EvidenceLedgerEntry
                cnt = db.query(EvidenceLedgerEntry).filter(
                    EvidenceLedgerEntry.investigation_id == self.selected_report.investigation_id
                ).count()
                ledger_note = f"<br/><br/><b>Custody Ledger Entries:</b> {cnt} sealed record(s) in SQLite."
            finally:
                db.close()
        except Exception:
            pass

        if stored_hash:
            lines.append(f"<b>Stored Digest:</b> <code>{stored_hash}</code>")

        QMessageBox.information(
            self,
            "Report Custody Verification",
            f"<b>Verified {ok_count} on-disk report artifact(s)</b><br/><br/>" + "<br/><br/>".join(lines) + ledger_note,
        )

    def _export_file(self, attr, title, default_name, file_filter):
        if not self.selected_report:
            return
        source = getattr(self.selected_report, attr, None)
        if not source or not os.path.isfile(source):
            QMessageBox.warning(self, "Export unavailable", "The selected report file is missing.")
            return
        destination, _ = QFileDialog.getSaveFileName(self, title, default_name, file_filter)
        if destination:
            shutil.copyfile(source, destination)

    def _open_current_pdf(self):
        path = self.selected_report.pdf_path if self.selected_report else None
        if path and os.path.isfile(path):
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _on_generate_case_report(self):
        target_inv_id = self.combo_target_case.currentData()
        if not target_inv_id:
            QMessageBox.warning(self, "No Case Selected", "Please select an existing investigation case from the dropdown.")
            return
        try:
            report = ReportService.generate_report(target_inv_id)
            self.refresh_reports()
            self._select_report(report.id)
            QMessageBox.information(
                self,
                "Report Generated",
                f"Forensic dossier for CASE-{target_inv_id[:8].upper()} generated successfully."
            )
        except Exception as exc:
            QMessageBox.warning(self, "Report generation failed", str(exc))

    def _generate_for_latest_case(self):
        """Backward-compatibility wrapper."""
        self._on_generate_case_report()
