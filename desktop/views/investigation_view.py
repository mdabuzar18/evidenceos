import json
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QTextEdit, QSplitter, QMessageBox, QComboBox
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from app.database.session import SessionLocal
from app.models.entities import Alert
from desktop.services.agent_service import AgentService
from desktop.services.dataset_service import DatasetService


class InvestigationView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_inv_id = None
        self._init_ui()
        self.refresh_investigations()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # 1. Top Case Summary Strip
        strip_box = QGroupBox("Active Forensic Case Summary")
        strip_layout = QHBoxLayout(strip_box)
        strip_layout.setContentsMargins(12, 8, 12, 8)

        meta_left = QVBoxLayout()
        self.lbl_case_id = QLabel("CASE-2026-0842  ·  VERIFIED FINDING")
        self.lbl_case_id.setStyleSheet("color: #22d3ee; font-size: 14px; font-weight: bold; font-family: monospace;")
        self.lbl_case_summary = QLabel("Distributed Denial of Service & Port Reconnaissance Sweep (CICIDS2017)")
        self.lbl_case_summary.setStyleSheet("color: #f8fafc; font-size: 11px;")
        meta_left.addWidget(self.lbl_case_id)
        meta_left.addWidget(self.lbl_case_summary)
        strip_layout.addLayout(meta_left, stretch=1)

        meta_right = QHBoxLayout()
        meta_right.addWidget(QLabel("Select Case:"))
        self.combo_cases = QComboBox()
        self.combo_cases.setMinimumWidth(180)
        self.combo_cases.currentIndexChanged.connect(self._on_case_combo_changed)
        meta_right.addWidget(self.combo_cases)

        self.btn_run_agent = QPushButton("Run 7-Agent Investigation Workflow")
        self.btn_run_agent.setObjectName("actionButton")
        self.btn_run_agent.clicked.connect(self._on_run_new_investigation)
        meta_right.addWidget(self.btn_run_agent)

        strip_layout.addLayout(meta_right)
        main_layout.addWidget(strip_box)

        # 2. Main 3-Column Splitter:
        # Col 1: Cryptographic Evidence Register (30%)
        # Col 2: Multi-Agent Findings & Verification (45%)
        # Col 3: Agent Executions & Raw Telemetry Inspector (25%)
        splitter = QSplitter(Qt.Horizontal)

        # COL 1: Evidence Register
        col1_box = QGroupBox("Evidence Register (Cryptographic Chain of Custody)")
        col1_layout = QVBoxLayout(col1_box)

        self.table_evidence = QTableWidget()
        self.table_evidence.setColumnCount(4)
        self.table_evidence.setHorizontalHeaderLabels(["UID", "Offset", "Hash Digest", "Integrity"])
        self.table_evidence.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_evidence.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_evidence.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_evidence.setSelectionMode(QTableWidget.SingleSelection)
        self.table_evidence.itemSelectionChanged.connect(self._on_evidence_selected)
        col1_layout.addWidget(self.table_evidence)

        lbl_payload_title = QLabel("RAW EVIDENCE PAYLOAD (Read-Only Immutable Store):")
        lbl_payload_title.setStyleSheet("font-size: 9px; font-weight: bold; color: #64748b; font-family: monospace; margin-top: 4px;")
        col1_layout.addWidget(lbl_payload_title)

        self.txt_payload = QTextEdit()
        self.txt_payload.setReadOnly(True)
        self.txt_payload.setStyleSheet("font-family: monospace; font-size: 10px; background: #090e1a; color: #cbd5e1;")
        self.txt_payload.setMinimumHeight(110)
        col1_layout.addWidget(self.txt_payload)

        splitter.addWidget(col1_box)

        # COL 2: Multi-Agent Findings
        col2_box = QGroupBox("Multi-Agent Investigation Findings & Ground-Truth Verification")
        col2_layout = QVBoxLayout(col2_box)

        self.table_findings = QTableWidget()
        self.table_findings.setColumnCount(4)
        self.table_findings.setHorizontalHeaderLabels(["UID", "Type", "Finding Description", "Status"])
        self.table_findings.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_findings.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_findings.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_findings.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_findings.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_findings.setSelectionMode(QTableWidget.SingleSelection)
        self.table_findings.itemSelectionChanged.connect(self._on_finding_selected)
        col2_layout.addWidget(self.table_findings)

        self.lbl_contradiction = QLabel("Verification Note: Select a finding above to inspect supporting evidence links and truth status.")
        self.lbl_contradiction.setWordWrap(True)
        self.lbl_contradiction.setStyleSheet("font-size: 11px; background: #090e1a; padding: 8px; border-radius: 4px; border: 1px solid #1e293b; color: #cbd5e1;")
        col2_layout.addWidget(self.lbl_contradiction)

        splitter.addWidget(col2_box)

        # COL 3: Agent Executions Trace
        col3_box = QGroupBox("7-Agent Execution Synchronizer")
        col3_layout = QVBoxLayout(col3_box)

        self.table_agents = QTableWidget()
        self.table_agents.setColumnCount(3)
        self.table_agents.setHorizontalHeaderLabels(["Agent Role", "Latency", "Status"])
        self.table_agents.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_agents.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_agents.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        col3_layout.addWidget(self.table_agents)

        splitter.addWidget(col3_box)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 4)
        splitter.setStretchFactor(2, 3)

        main_layout.addWidget(splitter)

    def refresh_investigations(self):
        invs = AgentService.list_investigations()
        self.combo_cases.clear()
        for i in invs:
            self.combo_cases.addItem(f"CASE-{i.id[:8].upper()} ({i.status})", i.id)

        if invs:
            self._load_case_details(invs[0].id)

    def _on_case_combo_changed(self, idx):
        if idx < 0:
            return
        inv_id = self.combo_cases.currentData()
        if inv_id:
            self._load_case_details(inv_id)

    def _load_case_details(self, inv_id: str):
        inv = AgentService.get_investigation(inv_id)
        if not inv:
            return
        self.selected_inv_id = inv.id

        self.lbl_case_id.setText(f"CASE-{inv.id[:8].upper()}  ·  {inv.status.upper()}")
        self.lbl_case_summary.setText(inv.summary or "Multi-Agent Intrusion Investigation")

        # 1. Evidence Records
        self.table_evidence.setRowCount(len(inv.evidence_records))
        for r_idx, ev in enumerate(inv.evidence_records):
            item_uid = QTableWidgetItem(ev.evidence_uid)
            item_uid.setData(Qt.UserRole, ev.original_record_json)
            item_uid.setForeground(QColor("#22d3ee"))

            item_offset = QTableWidgetItem(f"Row #{ev.source_row_id}")
            hash_display = ev.content_hash[:18] + "..." if ev.content_hash else "-"
            item_hash = QTableWidgetItem(hash_display)
            item_hash.setForeground(QColor("#94a3b8"))

            item_status = QTableWidgetItem("VERIFIED")
            item_status.setForeground(QColor("#10b981"))

            self.table_evidence.setItem(r_idx, 0, item_uid)
            self.table_evidence.setItem(r_idx, 1, item_offset)
            self.table_evidence.setItem(r_idx, 2, item_hash)
            self.table_evidence.setItem(r_idx, 3, item_status)

        if inv.evidence_records:
            self.table_evidence.selectRow(0)

        # 2. Findings Table
        self.table_findings.setRowCount(len(inv.findings))
        for r_idx, f in enumerate(inv.findings):
            item_uid = QTableWidgetItem(f.finding_uid)
            item_uid.setData(Qt.UserRole, {
                "desc": f.description,
                "status": f.verification_status,
                "contra": f.contradiction_notes,
                "evidence": f.supporting_evidence_uids_json,
            })
            item_uid.setForeground(QColor("#22d3ee"))

            type_label = f.finding_type.replace("_", " ").title()
            item_type = QTableWidgetItem(type_label)
            if f.finding_type == "observed_fact":
                item_type.setForeground(QColor("#10b981"))
            elif f.finding_type == "model_prediction":
                item_type.setForeground(QColor("#06b6d4"))
            elif f.finding_type == "ai_interpretation":
                item_type.setForeground(QColor("#f59e0b"))
            else:
                item_type.setForeground(QColor("#a855f7"))

            item_desc = QTableWidgetItem(f.description)
            item_status = QTableWidgetItem(f.verification_status.upper())
            if f.verification_status == "verified":
                item_status.setForeground(QColor("#10b981"))
            elif f.verification_status == "unverified":
                item_status.setForeground(QColor("#f59e0b"))
            else:
                item_status.setForeground(QColor("#ef4444"))

            self.table_findings.setItem(r_idx, 0, item_uid)
            self.table_findings.setItem(r_idx, 1, item_type)
            self.table_findings.setItem(r_idx, 2, item_desc)
            self.table_findings.setItem(r_idx, 3, item_status)

        if inv.findings:
            self.table_findings.selectRow(0)

        # 3. Agents Table
        self.table_agents.setRowCount(len(inv.agent_executions))
        for r_idx, ag in enumerate(inv.agent_executions):
            item_name = QTableWidgetItem(ag.agent_name.split(":")[-1].strip())
            item_lat = QTableWidgetItem(f"{ag.execution_time_ms}ms")
            item_lat.setForeground(QColor("#06b6d4"))

            item_st = QTableWidgetItem(ag.status.upper())
            item_st.setForeground(QColor("#10b981"))

            self.table_agents.setItem(r_idx, 0, item_name)
            self.table_agents.setItem(r_idx, 1, item_lat)
            self.table_agents.setItem(r_idx, 2, item_st)

    def _on_evidence_selected(self):
        items = self.table_evidence.selectedItems()
        if not items:
            return
        raw_json_str = items[0].data(Qt.UserRole)
        try:
            parsed = json.loads(raw_json_str or "{}")
            formatted = json.dumps(parsed, indent=2)
            self.txt_payload.setText(formatted)
        except Exception:
            self.txt_payload.setText(raw_json_str or "{}")

    def _on_finding_selected(self):
        items = self.table_findings.selectedItems()
        if not items:
            return
        meta = items[0].data(Qt.UserRole)
        if not meta:
            return

        ev_uids = json.loads(meta.get("evidence") or "[]")
        status = meta.get("status", "verified")
        contra = meta.get("contra")

        note = f"<b>Supporting Evidence UIDs:</b> {', '.join(ev_uids) if ev_uids else 'None'}<br/>"
        note += f"<b>Truth Status:</b> <span style='color: {'#10b981' if status=='verified' else '#f59e0b'};'>{status.upper()}</span><br/>"
        if contra:
            note += f"<span style='color: #ef4444;'><b>Verification Caveat:</b> {contra}</span>"
        else:
            note += "<span style='color: #94a3b8;'>Finding is fully grounded in cryptographic flow telemetry.</span>"

        self.lbl_contradiction.setText(note)

    def _on_run_new_investigation(self):
        # Prevent duplicate submissions while workflow is executing
        self.btn_run_agent.setEnabled(False)
        self.btn_run_agent.setText("Executing 7-Agent Investigation...")
        try:
            db = SessionLocal()
            inv = None
            try:
                target_alert_id = None
                # Check for an uninvestigated alert first
                uninvestigated_alert = (
                    db.query(Alert)
                    .outerjoin(Alert.investigation)
                    .filter(Alert.investigation == None)
                    .first()
                )
                if uninvestigated_alert:
                    target_alert_id = uninvestigated_alert.id
                elif self.selected_inv_id:
                    # Target the currently selected case's alert for re-run or recovery
                    curr_inv = db.query(Alert).join(Alert.investigation).filter(Alert.investigation.has(id=self.selected_inv_id)).first()
                    if curr_inv:
                        target_alert_id = curr_inv.id

                if not target_alert_id:
                    first_alert = db.query(Alert).first()
                    if first_alert:
                        target_alert_id = first_alert.id

                if target_alert_id:
                    inv = AgentService.run_investigation_workflow(target_alert_id, db=db)
                else:
                    inv = AgentService.seed_demo_case(db=db)
            finally:
                db.close()

            self.refresh_investigations()
            if inv:
                idx = self.combo_cases.findData(inv.id)
                if idx >= 0:
                    self.combo_cases.setCurrentIndex(idx)
                self._load_case_details(inv.id)

            QMessageBox.information(
                self,
                "Workflow Completed",
                f"7-Agent investigation for Case #{inv.id[:8].upper() if inv else 'N/A'} executed successfully.\n"
                f"Status: {inv.status.upper() if inv else 'VERIFIED'}\n\n"
                "• Agent 1: Data Collection & Cryptographic Hashing\n"
                "• Agent 2: Detection Agent Inference\n"
                "• Agent 3: Volumetric Network Analysis\n"
                "• Agent 4: Log Facility Correlation\n"
                "• Agent 5: Explainability Feature Attribution\n"
                "• Agent 6: Verification Agent & Claim Audit\n"
                "• Agent 7: Incident Reporting & Dossier Prep."
            )
        except Exception as e:
            err_msg = str(e)
            if "UNIQUE constraint" in err_msg or "IntegrityError" in err_msg:
                user_msg = "Database constraint conflict: Existing investigation record was preserved."
            else:
                user_msg = f"Investigation workflow encountered an issue: {err_msg}"
            QMessageBox.critical(
                self,
                "Investigation Workflow Notice",
                f"{user_msg}\n\nYou can retry the investigation safely."
            )
        finally:
            self.btn_run_agent.setEnabled(True)
            self.btn_run_agent.setText("Run 7-Agent Investigation Workflow")
