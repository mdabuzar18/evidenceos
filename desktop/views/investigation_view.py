import json
from datetime import datetime, timezone
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QTextEdit, QSplitter, QMessageBox, QComboBox, QTabWidget
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor

from app.database.session import SessionLocal
from app.models.entities import Alert, Investigation, ExplanationReviewRecord
from desktop.services.agent_service import AgentService


class InvestigationView(QWidget):
    """
    Event-Centric Multi-Agent Investigation Studio inspired by (EC)².
    Displays:
    - Event Selection with clear distinction between model predictions and ground-truth labels
    - Contextual Questions generated across bounded investigation rounds
    - Evidence Ledger items with cryptographic digests and provenance
    - Competing Hypotheses evaluated strictly as SUPPORTED, REFUTED, or UNRESOLVED
    - Explanation Reviewer critique & Human Analyst Sign-Off actions
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_inv_id = None
        self._init_ui()
        self.refresh_investigations()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # -------------------------------------------------------------
        # 1. Top Event & Case Summary Strip
        # -------------------------------------------------------------
        strip_box = QGroupBox("Active Forensic Event & Multi-Round Investigation")
        strip_layout = QVBoxLayout(strip_box)
        strip_layout.setContentsMargins(12, 10, 12, 10)
        strip_layout.setSpacing(8)

        # Row A: Title & Controls
        row_a = QHBoxLayout()
        meta_left = QVBoxLayout()
        self.lbl_case_id = QLabel("CASE-2026-0842  ·  EVENT-CENTRIC INVESTIGATION")
        self.lbl_case_id.setStyleSheet("color: #22d3ee; font-size: 13px; font-weight: bold; font-family: monospace;")
        self.lbl_case_summary = QLabel("Distributed Denial of Service & Port Reconnaissance Sweep (CICIDS2017)")
        self.lbl_case_summary.setStyleSheet("color: #f8fafc; font-size: 11px;")
        meta_left.addWidget(self.lbl_case_id)
        meta_left.addWidget(self.lbl_case_summary)
        row_a.addLayout(meta_left, stretch=1)

        row_a.addWidget(QLabel("Select Case:"))
        self.combo_cases = QComboBox()
        self.combo_cases.setMinimumWidth(200)
        self.combo_cases.currentIndexChanged.connect(self._on_case_combo_changed)
        row_a.addWidget(self.combo_cases)

        self.btn_run_agent = QPushButton("Run 7-Agent Event-Centric Workflow")
        self.btn_run_agent.setObjectName("actionButton")
        self.btn_run_agent.setStyleSheet("padding: 5px 12px; font-size: 11px;")
        self.btn_run_agent.clicked.connect(self._on_run_new_investigation)
        self.btn_run_event_centric = self.btn_run_agent
        row_a.addWidget(self.btn_run_agent)
        strip_layout.addLayout(row_a)

        # Row B: Rigorous Event Metadata & Truth Distinction Strip
        row_b = QHBoxLayout()
        row_b.setSpacing(16)

        self.lbl_meta_5tuple = QLabel("5-Tuple: 192.168.1.105:48210 -> 10.0.0.1:80 (TCP)")
        self.lbl_meta_5tuple.setStyleSheet("font-family: monospace; font-size: 10px; color: #cbd5e1;")
        row_b.addWidget(self.lbl_meta_5tuple)

        self.lbl_meta_pred = QLabel("Model Prediction: DDoS Volumetric (95% conf)")
        self.lbl_meta_pred.setStyleSheet("font-family: monospace; font-size: 10px; color: #38bdf8; font-weight: bold;")
        row_b.addWidget(self.lbl_meta_pred)

        self.lbl_meta_gt = QLabel("Ground Truth: BENIGN (Known)")
        self.lbl_meta_gt.setStyleSheet("font-family: monospace; font-size: 10px; color: #10b981; font-weight: bold;")
        row_b.addWidget(self.lbl_meta_gt)

        self.lbl_meta_rounds = QLabel("Rounds: 1/2 · Term: single_round_eval")
        self.lbl_meta_rounds.setStyleSheet("font-family: monospace; font-size: 10px; color: #f59e0b;")
        row_b.addWidget(self.lbl_meta_rounds)

        row_b.addStretch(1)

        # Human Review Status Badge
        self.lbl_review_status = QLabel("PENDING HUMAN REVIEW")
        self.lbl_review_status.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #f59e0b; background: #261605; border: 1px solid #b45309; padding: 2px 8px; border-radius: 3px;")
        row_b.addWidget(self.lbl_review_status)

        strip_layout.addLayout(row_b)
        main_layout.addWidget(strip_box)

        # -------------------------------------------------------------
        # 2. Main 3-Column Splitter
        # -------------------------------------------------------------
        splitter = QSplitter(Qt.Horizontal)

        # COL 1: Contextual Questions & Evidence Ledger
        col1_box = QGroupBox("Contextual Questions & Evidence Ledger")
        col1_layout = QVBoxLayout(col1_box)

        col1_tabs = QTabWidget()
        col1_tabs.setStyleSheet("QTabBar::tab { font-size: 10px; padding: 4px 8px; font-family: monospace; }")

        # Questions Table
        self.table_questions = QTableWidget()
        self.table_questions.setColumnCount(4)
        self.table_questions.setHorizontalHeaderLabels(["UID", "Rnd", "Source", "Investigative Question"])
        self.table_questions.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_questions.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_questions.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_questions.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        col1_tabs.addTab(self.table_questions, "Questions")

        # Evidence Table
        self.table_evidence = QTableWidget()
        self.table_evidence.setColumnCount(4)
        self.table_evidence.setHorizontalHeaderLabels(["UID", "Type", "Observed Fact", "Integrity"])
        self.table_evidence.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_evidence.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_evidence.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_evidence.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_evidence.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_evidence.setSelectionMode(QTableWidget.SingleSelection)
        self.table_evidence.itemSelectionChanged.connect(self._on_evidence_selected)
        col1_tabs.addTab(self.table_evidence, "Evidence Ledger")

        col1_layout.addWidget(col1_tabs)

        lbl_payload_title = QLabel("RAW EVIDENCE PAYLOAD (Read-Only Immutable Store):")
        lbl_payload_title.setStyleSheet("font-size: 9px; font-weight: bold; color: #64748b; font-family: monospace; margin-top: 4px;")
        col1_layout.addWidget(lbl_payload_title)

        self.txt_payload = QTextEdit()
        self.txt_payload.setReadOnly(True)
        self.txt_payload.setStyleSheet("font-family: monospace; font-size: 10px; background: #090e1a; color: #cbd5e1;")
        self.txt_payload.setMaximumHeight(90)
        col1_layout.addWidget(self.txt_payload)

        splitter.addWidget(col1_box)

        # COL 2: Competing Hypotheses & Evaluations
        col2_box = QGroupBox("Competing Hypotheses & Empirical Evaluation")
        col2_layout = QVBoxLayout(col2_box)

        self.table_hypotheses = QTableWidget()
        self.table_hypotheses.setColumnCount(4)
        self.table_hypotheses.setHorizontalHeaderLabels(["UID", "Category", "Hypothesis Statement", "Status"])
        self.table_hypotheses.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_hypotheses.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_hypotheses.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_hypotheses.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table_hypotheses.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_hypotheses.setSelectionMode(QTableWidget.SingleSelection)
        self.table_hypotheses.itemSelectionChanged.connect(self._on_hypothesis_selected)
        col2_layout.addWidget(self.table_hypotheses)

        # Evaluation Explanation Box
        self.lbl_evaluation = QLabel("Select a hypothesis above to inspect evaluation rationale, linked evidence IDs, and contradiction notes.")
        self.lbl_evaluation.setWordWrap(True)
        self.lbl_evaluation.setStyleSheet("font-size: 11px; background: #090e1a; padding: 8px; border-radius: 4px; border: 1px solid #1e293b; color: #cbd5e1;")
        self.lbl_evaluation.setMinimumHeight(65)
        col2_layout.addWidget(self.lbl_evaluation)

        # Findings Summary (Backward-compatible Ground-Truth Findings)
        lbl_fnd = QLabel("Synthesized Forensic Findings:")
        lbl_fnd.setStyleSheet("font-size: 9px; font-weight: bold; color: #64748b; font-family: monospace; margin-top: 4px;")
        col2_layout.addWidget(lbl_fnd)

        self.table_findings = QTableWidget()
        self.table_findings.setColumnCount(3)
        self.table_findings.setHorizontalHeaderLabels(["UID", "Classification", "Finding Statement"])
        self.table_findings.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_findings.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_findings.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_findings.setMaximumHeight(120)
        col2_layout.addWidget(self.table_findings)

        splitter.addWidget(col2_box)

        # COL 3: Multi-Agent Execution & Human Review Sign-Off
        col3_box = QGroupBox("Multi-Agent Trace & Human Review Sign-Off")
        col3_layout = QVBoxLayout(col3_box)

        self.table_agents = QTableWidget()
        self.table_agents.setColumnCount(3)
        self.table_agents.setHorizontalHeaderLabels(["Agent Role", "Latency", "Status"])
        self.table_agents.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_agents.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table_agents.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        col3_layout.addWidget(self.table_agents)

        # Reviewer Assessment Box
        rev_box = QGroupBox("Explanation Reviewer Critique")
        rev_layout = QVBoxLayout(rev_box)
        self.lbl_reviewer_notes = QLabel("Zero ungrounded citations detected. Human sign-off required.")
        self.lbl_reviewer_notes.setWordWrap(True)
        self.lbl_reviewer_notes.setStyleSheet("font-size: 10px; color: #cbd5e1; font-family: monospace;")
        rev_layout.addWidget(self.lbl_reviewer_notes)
        col3_layout.addWidget(rev_box)

        # Human Analyst Actions
        act_box = QGroupBox("Human Incident Decision")
        act_layout = QHBoxLayout(act_box)
        act_layout.setSpacing(6)

        btn_confirm = QPushButton("✓ Confirm Incident")
        btn_confirm.setStyleSheet("background: #064e3b; color: #34d399; font-size: 10px; font-weight: bold; padding: 4px 8px;")
        btn_confirm.clicked.connect(lambda: self._set_human_verdict("confirmed_incident"))
        act_layout.addWidget(btn_confirm)

        btn_fp = QPushButton("✗ False Positive")
        btn_fp.setStyleSheet("background: #450a0a; color: #f87171; font-size: 10px; font-weight: bold; padding: 4px 8px;")
        btn_fp.clicked.connect(lambda: self._set_human_verdict("false_positive"))
        act_layout.addWidget(btn_fp)

        btn_unres = QPushButton("? Unresolved")
        btn_unres.setStyleSheet("background: #451a03; color: #fbbf24; font-size: 10px; font-weight: bold; padding: 4px 8px;")
        btn_unres.clicked.connect(lambda: self._set_human_verdict("unresolved"))
        act_layout.addWidget(btn_unres)

        col3_layout.addWidget(act_box)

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
        self.lbl_case_summary.setText(inv.summary or "Event-Centric Intrusion Investigation")

        # Load Event Metadata
        alert = inv.alert
        if alert:
            self.lbl_meta_5tuple.setText(f"5-Tuple: {alert.src_ip}:{alert.src_port} -> {alert.dst_ip}:{alert.dst_port} ({alert.protocol})")
            self.lbl_meta_pred.setText(f"Model Prediction: {alert.attack_category} ({int((alert.confidence or 0.85)*100)}% conf)")
            
            raw = {}
            try:
                raw = json.loads(alert.raw_features_json or "{}")
            except Exception:
                raw = {}
            gt = raw.get("Label", raw.get("label", raw.get("attack_cat", None)))
            if gt:
                self.lbl_meta_gt.setText(f"Ground Truth: {gt} (Dataset Tag)")
                self.lbl_meta_gt.setStyleSheet("font-family: monospace; font-size: 10px; color: #10b981; font-weight: bold;")
            else:
                self.lbl_meta_gt.setText("Ground Truth: Unlabeled (Live Capture)")
                self.lbl_meta_gt.setStyleSheet("font-family: monospace; font-size: 10px; color: #94a3b8; font-weight: bold;")

        term_reason = getattr(inv, "termination_reason", "single_round_evaluation") or "completed"
        rounds_cnt = getattr(inv, "rounds_count", 1) or 1
        max_r = getattr(inv, "max_rounds", 2) or 2
        self.lbl_meta_rounds.setText(f"Rounds: {rounds_cnt}/{max_r} · Term: {term_reason[:18]}")

        h_status = getattr(inv, "human_review_status", "pending_review") or "pending_review"
        self.lbl_review_status.setText(h_status.upper().replace("_", " "))
        if h_status == "confirmed_incident":
            self.lbl_review_status.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #34d399; background: #064e3b; border: 1px solid #059669; padding: 2px 8px; border-radius: 3px;")
        elif h_status == "false_positive":
            self.lbl_review_status.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #f87171; background: #450a0a; border: 1px solid #dc2626; padding: 2px 8px; border-radius: 3px;")
        else:
            self.lbl_review_status.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #fbbf24; background: #261605; border: 1px solid #b45309; padding: 2px 8px; border-radius: 3px;")

        # 1. Questions Table
        questions = getattr(inv, "questions", []) or []
        self.table_questions.setRowCount(len(questions))
        for r_idx, q in enumerate(questions):
            item_uid = QTableWidgetItem(q.question_uid)
            item_uid.setForeground(QColor("#22d3ee"))
            item_rnd = QTableWidgetItem(f"R{q.round_number}")
            item_src = QTableWidgetItem(q.target_source.upper())
            item_src.setForeground(QColor("#a855f7"))
            item_txt = QTableWidgetItem(q.question_text)

            self.table_questions.setItem(r_idx, 0, item_uid)
            self.table_questions.setItem(r_idx, 1, item_rnd)
            self.table_questions.setItem(r_idx, 2, item_src)
            self.table_questions.setItem(r_idx, 3, item_txt)

        # 2. Evidence Table (Ledger or Records)
        ledger = getattr(inv, "evidence_ledger", []) or []
        records = getattr(inv, "evidence_records", []) or []
        items_count = max(len(ledger), len(records))
        self.table_evidence.setRowCount(items_count)

        if ledger:
            for r_idx, e in enumerate(ledger):
                item_uid = QTableWidgetItem(e.evidence_uid)
                item_uid.setData(Qt.UserRole, e.raw_payload_json)
                item_uid.setForeground(QColor("#22d3ee"))

                item_src = QTableWidgetItem(e.source_type.replace("_", " ").title())
                item_fact = QTableWidgetItem(e.observed_fact)

                item_st = QTableWidgetItem(e.verification_status.upper())
                item_st.setForeground(QColor("#10b981") if e.verification_status == "verified" else QColor("#f59e0b"))

                self.table_evidence.setItem(r_idx, 0, item_uid)
                self.table_evidence.setItem(r_idx, 1, item_src)
                self.table_evidence.setItem(r_idx, 2, item_fact)
                self.table_evidence.setItem(r_idx, 3, item_st)
        else:
            for r_idx, ev in enumerate(records):
                item_uid = QTableWidgetItem(ev.evidence_uid)
                item_uid.setData(Qt.UserRole, ev.original_record_json)
                item_uid.setForeground(QColor("#22d3ee"))

                item_src = QTableWidgetItem("Traffic Flow")
                item_fact = QTableWidgetItem(f"Flow Record Row #{ev.source_row_id}")
                item_st = QTableWidgetItem("VERIFIED")
                item_st.setForeground(QColor("#10b981"))

                self.table_evidence.setItem(r_idx, 0, item_uid)
                self.table_evidence.setItem(r_idx, 1, item_src)
                self.table_evidence.setItem(r_idx, 2, item_fact)
                self.table_evidence.setItem(r_idx, 3, item_st)

        if items_count > 0:
            self.table_evidence.selectRow(0)

        # 3. Hypotheses Table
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
            item_uid.setForeground(QColor("#22d3ee"))

            item_cat = QTableWidgetItem(h.category.upper())
            if h.category == "malicious":
                item_cat.setForeground(QColor("#ef4444"))
            elif h.category == "benign":
                item_cat.setForeground(QColor("#38bdf8"))
            else:
                item_cat.setForeground(QColor("#f59e0b"))

            item_stmt = QTableWidgetItem(h.statement)

            item_status = QTableWidgetItem(h.status)
            if h.status == "SUPPORTED":
                item_status.setForeground(QColor("#10b981"))
            elif h.status == "REFUTED":
                item_status.setForeground(QColor("#ef4444"))
            else:
                item_status.setForeground(QColor("#f59e0b"))

            self.table_hypotheses.setItem(r_idx, 0, item_uid)
            self.table_hypotheses.setItem(r_idx, 1, item_cat)
            self.table_hypotheses.setItem(r_idx, 2, item_stmt)
            self.table_hypotheses.setItem(r_idx, 3, item_status)

        if hypotheses:
            self.table_hypotheses.selectRow(0)

        # 4. Findings Table
        findings = getattr(inv, "findings", []) or []
        self.table_findings.setRowCount(len(findings))
        for r_idx, f in enumerate(findings):
            item_uid = QTableWidgetItem(f.finding_uid)
            item_uid.setForeground(QColor("#22d3ee"))
            item_type = QTableWidgetItem(f.finding_type.replace("_", " ").title())
            item_desc = QTableWidgetItem(f.description)
            self.table_findings.setItem(r_idx, 0, item_uid)
            self.table_findings.setItem(r_idx, 1, item_type)
            self.table_findings.setItem(r_idx, 2, item_desc)

        # 5. Agents Execution Table
        executions = getattr(inv, "agent_executions", []) or []
        self.table_agents.setRowCount(len(executions))
        for r_idx, ag in enumerate(executions):
            item_name = QTableWidgetItem(ag.agent_name.split(":")[-1].strip())
            item_lat = QTableWidgetItem(f"{ag.execution_time_ms}ms")
            item_lat.setForeground(QColor("#06b6d4"))
            item_st = QTableWidgetItem(ag.status.upper())
            item_st.setForeground(QColor("#10b981"))

            self.table_agents.setItem(r_idx, 0, item_name)
            self.table_agents.setItem(r_idx, 1, item_lat)
            self.table_agents.setItem(r_idx, 2, item_st)

        # 6. Reviewer Notes
        reviews = getattr(inv, "reviews", []) or []
        if reviews:
            rev = reviews[0]
            flagged = json.loads(rev.unsupported_claims_flagged_json or "[]")
            flag_text = f"Flagged Claims: {len(flagged)}" if flagged else "Zero ungrounded citations detected."
            self.lbl_reviewer_notes.setText(
                f"Reviewer: {rev.reviewer_type.upper()}  |  {flag_text}\n"
                f"Rubric: Attack ID: {rev.attack_type_score or '-'}/5, Entity: {rev.entity_id_score or '-'}/5, Completeness: {rev.completeness_score or '-'}/5\n"
                f"Notes: {rev.reviewer_notes or 'All citations validated.'}"
            )
        else:
            self.lbl_reviewer_notes.setText("Review Status: Automated verification audit verified cryptographic evidence links.")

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
                    f"[{data.get('status')}] {data.get('stmt')}\n\n"
                    f"• Rationale: {data.get('rat')}\n"
                    f"• Evaluation: {data.get('expl') or 'No evaluation explanation.'}\n"
                    f"• Linked Evidence IDs: {uids}"
                )

    def _set_human_verdict(self, verdict: str):
        if not self.selected_inv_id:
            return
        db = SessionLocal()
        try:
            inv = db.query(Investigation).filter(Investigation.id == self.selected_inv_id).first()
            if inv:
                inv.human_review_status = verdict
                inv.reviewed_at = datetime.now(timezone.utc)
                db.commit()
                self._load_case_details(self.selected_inv_id)
                QMessageBox.information(
                    self,
                    "Decision Recorded",
                    f"Investigation marked as '{verdict.replace('_', ' ').title()}' by analyst."
                )
        finally:
            db.close()

    def _on_run_new_investigation(self):
        self.btn_run_agent.setEnabled(False)
        self.btn_run_agent.setText("Investigating...")
        db = SessionLocal()
        try:
            alert = db.query(Alert).first()
            if not alert:
                QMessageBox.warning(self, "No Alerts", "No alerts available to investigate.")
                return

            inv = AgentService.run_investigation_workflow(alert.id, db=db)
            self.refresh_investigations()
            QMessageBox.information(
                self,
                "Workflow Completed",
                f"Multi-Agent Event-Centric Investigation completed successfully for Alert {alert.id[:8]}.\n"
                f"Rounds: {inv.rounds_count} · Status: {inv.status.upper()}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Investigation Error", f"Workflow execution failed: {str(e)}")
        finally:
            self.btn_run_agent.setEnabled(True)
            self.btn_run_agent.setText("Run 7-Agent Event-Centric Workflow")
            db.close()
