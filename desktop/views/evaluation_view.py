import json
import os
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QTabWidget, QTextEdit, QComboBox, QSpinBox, QMessageBox,
    QProgressBar, QScrollArea, QFrame
)
from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QColor

from app.database.session import SessionLocal
from app.models.entities import ModelVersion, Investigation
from desktop.services.evaluation_service import EvaluationService
from desktop.widgets.metric_card import MetricCard


class EvaluationView(QWidget):
    """
    Research Evaluation & Experiments View:
    - Supervised Detection Evaluation on Held-Out Test Set
    - Controlled Multi-Agent Ablation Experiments
    - Expert Rubric Scoring & Human Incident Sign-off
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self._init_ui()
        self.refresh_all()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # Header Strip
        strip_box = QGroupBox("Scientific Evaluation && Experimental Benchmark Studio")
        strip_layout = QHBoxLayout(strip_box)
        strip_layout.setContentsMargins(12, 8, 12, 8)

        meta_left = QVBoxLayout()
        lbl_title = QLabel("EVALUATION & EXPERIMENTS  ·  RESEARCH ALIGNED (EC² BENCHMARK)")
        lbl_title.setStyleSheet("color: #22d3ee; font-size: 13px; font-weight: bold; font-family: monospace;")
        lbl_sub = QLabel("Rigorous leak-free detection evaluation, controlled agent ablations, and expert explanation rubrics.")
        lbl_sub.setStyleSheet("color: #94a3b8; font-size: 11px;")
        meta_left.addWidget(lbl_title)
        meta_left.addWidget(lbl_sub)
        strip_layout.addLayout(meta_left, stretch=1)

        btn_run_ablation = QPushButton("Run Controlled Ablations")
        btn_run_ablation.setObjectName("actionButton")
        btn_run_ablation.setStyleSheet("padding: 6px 14px; font-size: 11px;")
        btn_run_ablation.clicked.connect(self._on_run_ablations)
        strip_layout.addWidget(btn_run_ablation)

        self.btn_cross_dataset = QPushButton("Cross-Dataset Eval")
        self.btn_cross_dataset.setObjectName("quietAction")
        self.btn_cross_dataset.setToolTip("Train on one persisted dataset and evaluate out-of-distribution generalization on another")
        self.btn_cross_dataset.clicked.connect(self._on_run_cross_dataset)
        strip_layout.addWidget(self.btn_cross_dataset)

        self.btn_zero_day_audit = QPushButton("🧪 Zero-Day & Drift")
        self.btn_zero_day_audit.setObjectName("quietAction")
        self.btn_zero_day_audit.setToolTip("Run unsupervised Zero-Day Anomaly Ensemble, Adversarial Evasion Stress-Test, and PSI Drift Monitor")
        self.btn_zero_day_audit.clicked.connect(self._on_run_zero_day_and_drift)
        strip_layout.addWidget(self.btn_zero_day_audit)

        btn_refresh = QPushButton("Refresh Metrics")
        btn_refresh.setStyleSheet("padding: 6px 12px; font-size: 11px;")
        btn_refresh.clicked.connect(self.refresh_all)
        strip_layout.addWidget(btn_refresh)

        main_layout.addWidget(strip_box)

        # Tab Widget
        self.tabs = QTabWidget()

        # Tab 1: Detection Evaluation
        self.tab_detection = self._build_detection_tab()
        self.tabs.addTab(self.tab_detection, "1. Held-Out Evaluation")

        # Tab 2: Ablation Experiments
        self.tab_ablations = self._build_ablation_tab()
        self.tabs.addTab(self.tab_ablations, "2. Controlled Ablations")

        # Tab 3: Expert Rubric & Human Review
        self.tab_expert = self._build_expert_tab()
        self.tabs.addTab(self.tab_expert, "3. Expert Rubric && Sign-Off")

        # Tab 4: Multi-Model Benchmark & ROC Curves
        self.tab_benchmark = self._build_benchmark_tab()
        self.tabs.addTab(self.tab_benchmark, "4. Model Benchmark && ROC")

        main_layout.addWidget(self.tabs, stretch=1)

    def _build_detection_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(8)

        # Top Metric Cards Row
        cards_layout = QHBoxLayout()
        cards_layout.setSpacing(8)

        self.card_acc = MetricCard("TEST ACCURACY", "0.0%", "Held-out test split (20%)", "#10b981")
        self.card_prec = MetricCard("MACRO PRECISION", "0.0%", "Unweighted class mean", "#38bdf8")
        self.card_rec = MetricCard("MACRO RECALL", "0.0%", "Sensitivity across classes", "#a855f7")
        self.card_f1 = MetricCard("MACRO F1-SCORE", "0.0%", "Harmonic mean metric", "#22d3ee")
        self.card_fpr = MetricCard("FALSE POSITIVE RATE", "0.0%", "False alarm frequency", "#f59e0b")

        cards_layout.addWidget(self.card_acc)
        cards_layout.addWidget(self.card_prec)
        cards_layout.addWidget(self.card_rec)
        cards_layout.addWidget(self.card_f1)
        cards_layout.addWidget(self.card_fpr)
        layout.addLayout(cards_layout)

        # Warnings Strip
        self.lbl_warnings = QLabel("No dataset warnings.")
        self.lbl_warnings.setWordWrap(True)
        from desktop.theme import MATERIALS
        self.lbl_warnings.setStyleSheet(f"font-size: 11px; color: {MATERIALS.hypothesis_unresolved}; background: {MATERIALS.hypothesis_unresolved_bg}; padding: 5px 10px; border: 1px solid {MATERIALS.hypothesis_unresolved_border}; border-radius: 4px;")
        layout.addWidget(self.lbl_warnings)

        # Dataset & Preprocessing Details
        details_box = QGroupBox("Evaluation Dataset && Protocol Metadata")
        d_layout = QHBoxLayout(details_box)
        d_layout.setContentsMargins(10, 6, 10, 6)

        self.lbl_det_metadata = QLabel("Loading model evaluation metadata...")
        self.lbl_det_metadata.setWordWrap(True)
        self.lbl_det_metadata.setStyleSheet(f"font-family: monospace; font-size: 10px; color: {MATERIALS.text_secondary};")
        d_layout.addWidget(self.lbl_det_metadata)
        layout.addWidget(details_box)

        # Classification Report Table
        tbl_box = QGroupBox("Per-Class Classification Report (Scikit-Learn)")
        tbl_layout = QVBoxLayout(tbl_box)
        tbl_layout.setContentsMargins(8, 6, 8, 8)
        self.table_class_report = QTableWidget()
        self.table_class_report.setColumnCount(5)
        self.table_class_report.setHorizontalHeaderLabels(["Class Label", "Precision", "Recall", "F1-Score", "Support"])
        self.table_class_report.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_class_report.verticalHeader().setDefaultSectionSize(22)
        self.table_class_report.verticalHeader().setVisible(False)
        self.table_class_report.setFixedHeight(165)
        tbl_layout.addWidget(self.table_class_report)
        layout.addWidget(tbl_box)
        layout.addStretch(1)

        return widget

    def _build_ablation_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        info_box = QGroupBox("Controlled Ablation Protocol & Historical Run Archive")
        i_layout = QVBoxLayout(info_box)
        lbl_info = QLabel(
            "Controlled comparison evaluating the contribution of each architectural component across identical event samples.\n"
            "Variants compare resolution rates (% of hypotheses supported/refuted vs unresolved), execution latency, and evidence retrieval depth."
        )
        lbl_info.setStyleSheet("color: #94a3b8; font-size: 11px;")
        i_layout.addWidget(lbl_info)

        # Run history row
        r_hist = QHBoxLayout()
        r_hist.addWidget(QLabel("Experiment Run:"))
        self.combo_ablation_runs = QComboBox()
        self.combo_ablation_runs.setMinimumWidth(280)
        self.combo_ablation_runs.currentIndexChanged.connect(self._on_ablation_run_selected)
        r_hist.addWidget(self.combo_ablation_runs)
        r_hist.addStretch(1)
        i_layout.addLayout(r_hist)

        self.lbl_ablation_meta = QLabel("No experiment selected.")
        self.lbl_ablation_meta.setStyleSheet("font-family: monospace; font-size: 10px; color: #38bdf8;")
        i_layout.addWidget(self.lbl_ablation_meta)

        layout.addWidget(info_box)

        self.table_ablations = QTableWidget()
        self.table_ablations.setColumnCount(7)
        self.table_ablations.setHorizontalHeaderLabels([
            "Architectural Variant", "Sample N", "Mean Latency (ms)",
            "Evidence Retriev.", "Hypothesis Res. %", "Supported", "Unresolved"
        ])
        self.table_ablations.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_ablations.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        self.table_ablations.setAlternatingRowColors(True)
        layout.addWidget(self.table_ablations, stretch=1)

        self.lbl_ablation_empty = QLabel(
            "No ablation experiments have been recorded. Click 'Run Controlled Ablations' above to execute and persist controlled comparisons across identical alerts."
        )
        self.lbl_ablation_empty.setAlignment(Qt.AlignCenter)
        self.lbl_ablation_empty.setStyleSheet("font-family: monospace; font-size: 11px; color: #64748b; padding: 20px;")
        layout.addWidget(self.lbl_ablation_empty)

        return widget

    def _build_expert_tab(self) -> QWidget:
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(10)

        form_box = QGroupBox("Human Expert Rubric (1 to 5 Ratings) · Mandatory Analyst Sign-Off")
        f_layout = QVBoxLayout(form_box)

        # Select Investigation
        row0 = QHBoxLayout()
        row0.addWidget(QLabel("Target Investigation:"))
        self.combo_invs = QComboBox()
        self.combo_invs.setMinimumWidth(260)
        row0.addWidget(self.combo_invs)
        row0.addStretch(1)
        f_layout.addLayout(row0)

        # Rubric Spinboxes (Default to 0 = Unrated so human analysts must deliberately rate)
        scores_row = QHBoxLayout()

        scores_row.addWidget(QLabel("1. Attack-Type ID (1-5):"))
        self.spin_attack = QSpinBox()
        self.spin_attack.setRange(0, 5)
        self.spin_attack.setValue(0)
        self.spin_attack.setSpecialValueText("Unrated")
        scores_row.addWidget(self.spin_attack)

        scores_row.addWidget(QLabel("2. Entity ID (1-5):"))
        self.spin_entity = QSpinBox()
        self.spin_entity.setRange(0, 5)
        self.spin_entity.setValue(0)
        self.spin_entity.setSpecialValueText("Unrated")
        scores_row.addWidget(self.spin_entity)

        scores_row.addWidget(QLabel("3. Completeness (1-5):"))
        self.spin_comp = QSpinBox()
        self.spin_comp.setRange(0, 5)
        self.spin_comp.setValue(0)
        self.spin_comp.setSpecialValueText("Unrated")
        scores_row.addWidget(self.spin_comp)

        scores_row.addStretch(1)
        f_layout.addLayout(scores_row)

        # Verdict Selection
        verdict_row = QHBoxLayout()
        verdict_row.addWidget(QLabel("Human Analyst Verdict:"))
        self.combo_verdict = QComboBox()
        self.combo_verdict.addItems([
            "confirmed_incident",
            "false_positive",
            "unresolved",
            "dismissed",
        ])
        verdict_row.addWidget(self.combo_verdict)
        verdict_row.addStretch(1)
        f_layout.addLayout(verdict_row)

        # Reviewer Notes
        f_layout.addWidget(QLabel("Analyst Forensic Assessment Notes:"))
        self.txt_expert_notes = QTextEdit()
        self.txt_expert_notes.setPlaceholderText("Enter qualitative evaluation of explanation clarity, factual grounding, and limitations...")
        self.txt_expert_notes.setMaximumHeight(80)
        f_layout.addWidget(self.txt_expert_notes)

        btn_submit = QPushButton("Submit Expert Evaluation && Sign-Off")
        btn_submit.setObjectName("actionButton")
        btn_submit.clicked.connect(self._on_submit_expert_review)
        f_layout.addWidget(btn_submit)

        layout.addWidget(form_box)

        # Stored Reviews Table
        rev_box = QGroupBox("Historical Expert Review Ledger (Human Decisions Only)")
        r_layout = QVBoxLayout(rev_box)
        self.table_reviews = QTableWidget()
        self.table_reviews.setColumnCount(6)
        self.table_reviews.setHorizontalHeaderLabels([
            "Case ID", "Reviewer", "Attack ID", "Entity ID", "Complete", "Verdict"
        ])
        self.table_reviews.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_reviews.setAlternatingRowColors(True)
        r_layout.addWidget(self.table_reviews)
        layout.addWidget(rev_box, stretch=1)

        return widget

    def refresh_all(self):
        self._refresh_detection()
        self._refresh_ablations()
        self._refresh_investigation_dropdown()
        self._refresh_reviews_table()

    def _refresh_ablations(self):
        runs = EvaluationService.get_persisted_ablation_experiments()
        self._cached_ablation_runs = runs
        self.combo_ablation_runs.blockSignals(True)
        self.combo_ablation_runs.clear()
        for r in runs:
            ts = r.get("timestamp", "")[:19].replace("T", " ")
            self.combo_ablation_runs.addItem(
                f"{r.get('id', 'RUN')} · {ts} ({r.get('sample_size', 0)} samples · {r.get('dataset_name', '')[:25]})",
                r.get("id")
            )
        self.combo_ablation_runs.blockSignals(False)

        if runs:
            self.table_ablations.setVisible(True)
            self.lbl_ablation_empty.setVisible(False)
            self._render_ablation_run(runs[0])
        else:
            self.table_ablations.setRowCount(0)
            self.table_ablations.setVisible(False)
            self.lbl_ablation_empty.setVisible(True)
            self.lbl_ablation_meta.setText("No experiment runs available. Execute ablations to generate metrics.")

    def _on_ablation_run_selected(self, idx: int):
        if idx < 0 or not getattr(self, "_cached_ablation_runs", None):
            return
        run_id = self.combo_ablation_runs.currentData()
        target = next((r for r in self._cached_ablation_runs if r.get("id") == run_id), None)
        if target:
            self._render_ablation_run(target)

    def _render_ablation_run(self, run_dict: dict):
        results = run_dict.get("results", [])
        self.table_ablations.setRowCount(0)
        for i, r in enumerate(results):
            self.table_ablations.insertRow(i)
            self.table_ablations.setItem(i, 0, QTableWidgetItem(r["variant"]))
            self.table_ablations.setItem(i, 1, QTableWidgetItem(str(r["sample_count"])))
            self.table_ablations.setItem(i, 2, QTableWidgetItem(str(r["mean_latency_ms"])))
            self.table_ablations.setItem(i, 3, QTableWidgetItem(f"{r['mean_evidence_count']} items"))

            res_item = QTableWidgetItem(f"{r['resolution_rate_pct']}%")
            if r["resolution_rate_pct"] >= 60:
                res_item.setForeground(QColor("#10b981"))
            else:
                res_item.setForeground(QColor("#f59e0b"))
            self.table_ablations.setItem(i, 4, res_item)

            self.table_ablations.setItem(i, 5, QTableWidgetItem(str(r["supported_count"])))
            self.table_ablations.setItem(i, 6, QTableWidgetItem(str(r["unresolved_count"])))

        sha_txt = f" | SHA-256: {run_dict.get('dataset_sha256')[:12]}..." if run_dict.get('dataset_sha256') else ""
        self.lbl_ablation_meta.setText(
            f"Dataset: {run_dict.get('dataset_name', 'CICIDS2017')}{sha_txt}  |  "
            f"Model: {run_dict.get('model_name', 'Random Forest')}  |  "
            f"Seed: {run_dict.get('random_seed', 42)}  |  "
            f"Duration: {run_dict.get('duration_ms', 0)} ms total"
        )

    def _refresh_detection(self):
        rep = EvaluationService.get_detection_evaluation_report()
        if not rep.get("has_model", False):
            self.lbl_warnings.setText(rep.get("message", "No model found."))
            return

        m = rep["metrics"]
        self.card_acc.set_value(f"{m['accuracy'] * 100:.1f}%")
        self.card_prec.set_value(f"{m['precision_macro'] * 100:.1f}%")
        self.card_rec.set_value(f"{m['recall_macro'] * 100:.1f}%")
        self.card_f1.set_value(f"{m['f1_macro'] * 100:.1f}%")
        self.card_fpr.set_value(f"{m['false_positive_rate'] * 100:.2f}%")

        # Warnings
        warns = rep.get("warnings", [])
        from desktop.theme import MATERIALS
        if rep.get("is_synthetic", False):
            self.lbl_warnings.setStyleSheet(f"font-size: 11px; color: {MATERIALS.hypothesis_unresolved}; background: {MATERIALS.hypothesis_unresolved_bg}; padding: 6px 10px; border: 1px solid {MATERIALS.hypothesis_unresolved_border}; border-radius: 4px;")
        elif rep.get("dataset_type") == "cicids2017":
            self.lbl_warnings.setStyleSheet(f"font-size: 11px; color: {MATERIALS.hypothesis_supported}; background: {MATERIALS.hypothesis_supported_bg}; padding: 6px 10px; border: 1px solid {MATERIALS.hypothesis_supported_border}; border-radius: 4px;")

        if warns:
            self.lbl_warnings.setText("⚠ " + " | ".join(warns))
            self.lbl_warnings.show()
        else:
            self.lbl_warnings.setText("✓ Dataset meets standard distribution benchmarks.")

        sha = rep.get("sha256_hash")
        sha_str = f"  |  SHA-256: {sha[:12]}..." if sha else ""
        meta_txt = (
            f"Model: {rep['model_name']} ({rep['algorithm']})  |  "
            f"Dataset: {rep['dataset_name']} ({rep['dataset_size']} rows){sha_str}  |  "
            f"Split: {rep['train_test_split']}  |  Seed: {rep['random_seed']}  |  "
            f"Target: {rep['target_label']}"
        )
        self.lbl_det_metadata.setText(meta_txt)

        # Per-class table
        report_dict = rep.get("classification_report", {})
        self.table_class_report.setRowCount(0)
        row_idx = 0
        for k, v in report_dict.items():
            if isinstance(v, dict) and "f1-score" in v:
                self.table_class_report.insertRow(row_idx)
                self.table_class_report.setItem(row_idx, 0, QTableWidgetItem(str(k)))
                self.table_class_report.setItem(row_idx, 1, QTableWidgetItem(f"{v.get('precision', 0.0):.3f}"))
                self.table_class_report.setItem(row_idx, 2, QTableWidgetItem(f"{v.get('recall', 0.0):.3f}"))
                self.table_class_report.setItem(row_idx, 3, QTableWidgetItem(f"{v.get('f1-score', 0.0):.3f}"))
                self.table_class_report.setItem(row_idx, 4, QTableWidgetItem(str(v.get('support', 0))))
                row_idx += 1

    def _on_run_ablations(self):
        results = EvaluationService.run_controlled_ablation_experiments(sample_size=3)
        self._refresh_ablations()

        QMessageBox.information(
            self,
            "Ablation Experiments Completed & Persisted",
            f"Successfully executed and persisted {len(results)} controlled architectural variants across identical alerts."
        )

    def _refresh_investigation_dropdown(self):
        db = SessionLocal()
        try:
            invs = db.query(Investigation).order_by(Investigation.created_at.desc()).limit(20).all()
            self.combo_invs.clear()
            for inv in invs:
                self.combo_invs.addItem(f"CASE-{inv.id[:8].upper()} ({inv.status})", inv.id)
        finally:
            db.close()

    def _refresh_reviews_table(self):
        from app.models.entities import ExplanationReviewRecord
        db = SessionLocal()
        try:
            reviews = db.query(ExplanationReviewRecord).order_by(ExplanationReviewRecord.created_at.desc()).limit(30).all()
            self.table_reviews.setRowCount(len(reviews))
            for i, r in enumerate(reviews):
                self.table_reviews.setItem(i, 0, QTableWidgetItem(f"CASE-{r.investigation_id[:8].upper()}"))
                self.table_reviews.setItem(i, 1, QTableWidgetItem(r.reviewer_type))
                self.table_reviews.setItem(i, 2, QTableWidgetItem(str(r.attack_type_score or "-")))
                self.table_reviews.setItem(i, 3, QTableWidgetItem(str(r.entity_id_score or "-")))
                self.table_reviews.setItem(i, 4, QTableWidgetItem(str(r.completeness_score or "-")))
                self.table_reviews.setItem(i, 5, QTableWidgetItem(r.human_verdict))
        finally:
            db.close()

    def _on_submit_expert_review(self):
        inv_id = self.combo_invs.currentData()
        if not inv_id:
            QMessageBox.warning(self, "No Case Selected", "Please select an investigation case to evaluate.")
            return

        at_score = self.spin_attack.value()
        ent_score = self.spin_entity.value()
        comp_score = self.spin_comp.value()

        if at_score == 0 or ent_score == 0 or comp_score == 0:
            QMessageBox.warning(
                self,
                "Ratings Incomplete",
                "Please assign an explicit score from 1 to 5 for all three rubric criteria:\n"
                "- Attack-Type ID\n- Entity ID\n- Completeness"
            )
            return

        verdict = self.combo_verdict.currentText()
        notes = self.txt_expert_notes.toPlainText().strip()

        try:
            EvaluationService.record_expert_review(
                investigation_id=inv_id,
                attack_type_score=at_score,
                entity_id_score=ent_score,
                completeness_score=comp_score,
                human_verdict=verdict,
                reviewer_notes=notes,
            )
            self._refresh_reviews_table()
            # Reset spinboxes to Unrated
            self.spin_attack.setValue(0)
            self.spin_entity.setValue(0)
            self.spin_comp.setValue(0)
            self.txt_expert_notes.clear()

            QMessageBox.information(
                self,
                "Expert Review Recorded",
                f"Evaluation for CASE-{inv_id[:8].upper()} successfully stored in forensic ledger.\n"
                f"Verdict: {verdict}\nRubric Mean: {(at_score + ent_score + comp_score) / 3.0:.1f} / 5.0"
            )
        except Exception as e:
            QMessageBox.critical(self, "Submission Error", f"Failed to record review: {str(e)}")

    def update_theme(self):
        from desktop.theme import MATERIALS
        if hasattr(self, "lbl_det_metadata"):
            self.lbl_det_metadata.setStyleSheet(f"font-family: monospace; font-size: 10px; color: {MATERIALS.text_secondary};")
        if hasattr(self, "lbl_warnings"):
            txt = self.lbl_warnings.text()
            if "GENUINE RESEARCH" in txt or "✓" in txt:
                self.lbl_warnings.setStyleSheet(
                    f"font-size: 11px; color: {MATERIALS.hypothesis_supported}; background: {MATERIALS.hypothesis_supported_bg}; "
                    f"padding: 6px 10px; border: 1px solid {MATERIALS.hypothesis_supported_border}; border-radius: 4px;"
                )
            else:
                self.lbl_warnings.setStyleSheet(
                    f"font-size: 11px; color: {MATERIALS.hypothesis_unresolved}; background: {MATERIALS.hypothesis_unresolved_bg}; "
                    f"padding: 6px 10px; border: 1px solid {MATERIALS.hypothesis_unresolved_border}; border-radius: 4px;"
                )
        for card in (getattr(self, "card_acc", None), getattr(self, "card_prec", None), getattr(self, "card_rec", None), getattr(self, "card_f1", None), getattr(self, "card_fpr", None)):
            if card is not None and hasattr(card, "update_theme"):
                card.update_theme()
        if hasattr(self, "roc_widget"):
            self.roc_widget.update()

    def _build_benchmark_tab(self) -> QWidget:
        from desktop.widgets.chart_widgets import ROCCurveWidget
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(8)

        bar = QHBoxLayout()
        self.lbl_bench_info = QLabel("Compare Classical ML, Neural MLP, Deep Autoencoder, and Zero-Day Ensemble on identical splits.")
        self.lbl_bench_info.setWordWrap(True)
        bar.addWidget(self.lbl_bench_info, 1)

        self.combo_bench_ds = QComboBox()
        self.combo_bench_ds.setMinimumWidth(200)
        self._populate_bench_datasets()
        bar.addWidget(self.combo_bench_ds)

        self.btn_run_leaderboard = QPushButton("⚡ Run 5-Model Benchmark")
        self.btn_run_leaderboard.setObjectName("actionButton")
        self.btn_run_leaderboard.clicked.connect(self._on_run_leaderboard)
        bar.addWidget(self.btn_run_leaderboard)
        layout.addLayout(bar)

        self.table_leaderboard = QTableWidget(0, 6)
        self.table_leaderboard.setHorizontalHeaderLabels([
            "Model Architecture", "Paradigm", "Accuracy", "Macro F1", "ROC-AUC", "Latency (ms)"
        ])
        self.table_leaderboard.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_leaderboard.verticalHeader().setVisible(False)
        self.table_leaderboard.setFixedHeight(175)
        layout.addWidget(self.table_leaderboard)

        self.roc_widget = ROCCurveWidget()
        layout.addWidget(self.roc_widget, 1)
        return widget

    def _populate_bench_datasets(self):
        from desktop.services.dataset_service import DatasetService
        if not hasattr(self, "combo_bench_ds"):
            return
        self.combo_bench_ds.clear()
        datasets = DatasetService.list_datasets()
        seen = set()
        for d in datasets:
            if not d.file_path or not os.path.isfile(d.file_path) or (d.row_count or 0) < 20:
                continue
            key = (d.name, d.row_count or 0)
            if key in seen:
                continue
            seen.add(key)
            self.combo_bench_ds.addItem(f"{d.name} ({d.row_count:,} rows)", d.id)
        # Prefer CICIDS2017 multi-class dataset by default if present
        for i in range(self.combo_bench_ds.count()):
            if "cicids" in self.combo_bench_ds.itemText(i).lower():
                self.combo_bench_ds.setCurrentIndex(i)
                break

    @staticmethod
    def _load_balanced_dataset_xy(ds, max_rows: int = 4000):
        import numpy as np
        import pandas as pd

        df = pd.read_csv(ds.file_path, nrows=20000, skipinitialspace=True)
        df.columns = [str(c).strip() for c in df.columns]
        tgt = (ds.target_column or "label").strip()
        if tgt not in df.columns:
            try:
                stored_cols = json.loads(ds.columns_json or "[]")
                if len(stored_cols) == df.shape[1]:
                    df = pd.read_csv(
                        ds.file_path,
                        nrows=20000,
                        header=None,
                        names=[str(c).strip() for c in stored_cols],
                        skipinitialspace=True,
                    )
            except Exception:
                pass
        if tgt not in df.columns:
            tgt = df.columns[-1]

        num_cols = [c for c in df.select_dtypes(include=["number"]).columns if c != tgt]
        if not num_cols:
            raise ValueError("No numeric flow features found in dataset.")

        y_str = (
            df[tgt]
            .fillna("BENIGN")
            .astype(str)
            .str.strip()
            .replace({"nan": "BENIGN", "NaN": "BENIGN", "None": "BENIGN", "": "BENIGN"})
        )
        y_bin = y_str.str.upper().apply(lambda v: 0 if "BENIGN" in v or v == "0" or "NORMAL" in v else 1).to_numpy()

        # Take balanced sample if dataset is large
        if len(df) > max_rows and len(np.unique(y_bin)) == 2:
            idx_0 = np.where(y_bin == 0)[0][: max_rows // 2]
            idx_1 = np.where(y_bin == 1)[0][: max_rows // 2]
            sel = np.concatenate([idx_0, idx_1])
            df = df.iloc[sel]
            y_bin = y_bin[sel]
        elif len(df) > max_rows:
            df = df.head(max_rows)
            y_bin = y_bin[:max_rows]

        X = df[num_cols].replace([float("inf"), float("-inf")], 0).fillna(0).to_numpy(dtype=float)
        return X, y_bin, num_cols

    def _on_run_leaderboard(self):
        import numpy as np
        from sklearn.model_selection import train_test_split
        from app.detection.neural_models import MultiModelBenchmarkEngine
        from desktop.services.dataset_service import DatasetService

        ds_id = self.combo_bench_ds.currentData() if hasattr(self, "combo_bench_ds") else None
        ds = DatasetService.get_dataset(ds_id) if ds_id else None
        if not ds:
            datasets = DatasetService.list_datasets()
            ds = next((d for d in datasets if d.file_path and os.path.isfile(d.file_path) and (d.row_count or 0) >= 20), None)
        if not ds:
            QMessageBox.information(self, "Benchmark", "Import a dataset with at least 20 rows first.")
            return
        try:
            X, y_bin, _ = self._load_balanced_dataset_xy(ds)
            if len(np.unique(y_bin)) < 2:
                raise ValueError(f"Dataset '{ds.name}' contains only one class in the sampled rows. Select another dataset (e.g. CICIDS2017).")

            X_tr, X_te, y_tr, y_te = train_test_split(X, y_bin, test_size=0.25, random_state=42, stratify=y_bin)
            res = MultiModelBenchmarkEngine.run_leaderboard(X_tr, X_te, y_tr, y_te)

            rows = res["leaderboard"]
            self.table_leaderboard.setRowCount(len(rows))
            for r_idx, row in enumerate(rows):
                vals = [
                    row["model"],
                    row["paradigm"],
                    f"{row['accuracy_pct']}%",
                    f"{row['f1_macro_pct']}%",
                    f"{row['roc_auc']:.4f}",
                    f"{row['latency_ms']:.2f}",
                ]
                for c_idx, val in enumerate(vals):
                    item = QTableWidgetItem(val)
                    if c_idx >= 2:
                        item.setTextAlignment(Qt.AlignCenter)
                    self.table_leaderboard.setItem(r_idx, c_idx, item)

            self.roc_widget.set_curves(res["roc_curves"])
            self.lbl_bench_info.setText(
                f"Benchmark complete on '{ds.name}' ({res['train_samples']} train / {res['test_samples']} test · {res['features_count']} features)."
            )
        except Exception as exc:
            QMessageBox.warning(self, "Benchmark Failed", str(exc))

    def _on_run_cross_dataset(self):
        from desktop.services.dataset_service import DatasetService
        from PySide6.QtWidgets import QInputDialog
        datasets = DatasetService.list_datasets()
        if len(datasets) < 2:
            QMessageBox.information(
                self,
                "Cross-Dataset Generalization",
                "At least 2 persisted datasets are required to run a Train-A → Test-B generalization benchmark."
            )
            return
        names = [f"{d.name} ({d.row_count} rows)" for d in datasets]
        src_choice, ok1 = QInputDialog.getItem(self, "Cross-Dataset Benchmark (1/2)", "Select Source Training Dataset (Train A):", names, 0, False)
        if not ok1:
            return
        tgt_choice, ok2 = QInputDialog.getItem(self, "Cross-Dataset Benchmark (2/2)", "Select Target Evaluation Dataset (Test B):", names, 1 if len(names) > 1 else 0, False)
        if not ok2:
            return
        ds_a = datasets[names.index(src_choice)]
        ds_b = datasets[names.index(tgt_choice)]
        try:
            res = EvaluationService.run_cross_dataset_benchmark(ds_a.id, ds_b.id)
            QMessageBox.information(
                self,
                "Cross-Dataset Generalization Result",
                f"<b>Train A:</b> {res['train_dataset']} ({res['train_rows']} rows)<br/>"
                f"<b>Test B:</b> {res['test_dataset']} ({res['test_rows']} rows)<br/>"
                f"<b>Aligned Numeric Features:</b> {res['common_features_count']}<br/><br/>"
                f"<b>Source Accuracy (Train A):</b> {res['train_accuracy_pct']}%<br/>"
                f"<b>Cross-Dataset Accuracy (Test B):</b> {res['cross_accuracy_pct']}%<br/>"
                f"<b>Cross-Dataset Macro F1:</b> {res['cross_f1_macro_pct']}%<br/>"
                f"<b>Domain Shift Drop:</b> {res['domain_shift_drop_pct']}%"
            )
        except Exception as exc:
            QMessageBox.warning(self, "Cross-Dataset Evaluation Failed", str(exc))

    def _on_run_zero_day_and_drift(self):
        import numpy as np
        import pandas as pd
        from app.detection.adversarial_tester import AdversarialRobustnessTester
        from app.detection.anomaly_ensemble import ZeroDayAnomalyEnsemble
        from app.detection.drift_monitor import TelemetryDriftMonitor
        from desktop.services.dataset_service import DatasetService
        from desktop.services.model_service import ModelService

        datasets = DatasetService.list_datasets()
        if not datasets:
            QMessageBox.information(self, "Zero-Day & Drift Audit", "Import a dataset first to run Zero-Day, Adversarial, and Drift audits.")
            return
        ds = datasets[0]
        if not os.path.isfile(ds.file_path):
            QMessageBox.warning(self, "Missing File", f"Dataset file not found: {ds.file_path}")
            return

        try:
            df = pd.read_csv(ds.file_path).head(1500)
            tgt = ds.target_column or "label"
            if tgt not in df.columns:
                tgt = df.columns[-1]
            num_cols = [c for c in df.select_dtypes(include=["number"]).columns if c != tgt]
            if not num_cols:
                raise ValueError("No numeric flow features found in dataset.")

            X = df[num_cols].replace([float("inf"), float("-inf")], 0).fillna(0).to_numpy(dtype=float)
            y_bin = df[tgt].astype(str).str.upper().apply(lambda v: 0 if "BENIGN" in v or v == "0" or "NORMAL" in v else 1).to_numpy()

            split = max(2, len(X) // 2)
            X_tr, X_te = X[:split], X[split:]
            y_tr, y_te = y_bin[:split], y_bin[split:]

            benign_tr = X_tr[y_tr == 0]
            if len(benign_tr) < 2:
                benign_tr = X_tr

            # 1. Zero-Day Anomaly Ensemble
            zd = ZeroDayAnomalyEnsemble().fit(benign_tr)
            zd_res = zd.evaluate(X_te, y_te)

            # 2. Telemetry Drift (Split 1 vs Split 2)
            drift_res = TelemetryDriftMonitor.analyze_drift(X_tr, X_te, list(num_cols))

            # 3. Adversarial Robustness on active model or RF baseline
            from sklearn.ensemble import RandomForestClassifier
            clf = RandomForestClassifier(n_estimators=40, max_depth=8, random_state=42)
            clf.fit(X_tr, y_tr)
            mal_samples = X_te[y_te == 1] if np.any(y_te == 1) else X_te[:5]
            adv_res = AdversarialRobustnessTester.evaluate_evasion_robustness(
                clf, mal_samples, np.mean(benign_tr, axis=0)
            )

            QMessageBox.information(
                self,
                "Zero-Day, Adversarial & Drift Audit",
                f"<b>Dataset:</b> {ds.name} ({len(df)} rows, {len(num_cols)} features)<br/><br/>"
                f"<b>1. Unsupervised Zero-Day Ensemble (IsolationForest + Mahalanobis):</b><br/>"
                f"• Zero-Day Detection Rate: <b>{zd_res['zero_day_detection_rate_pct']}%</b><br/>"
                f"• False Alarm Rate: <b>{zd_res['false_alarm_rate_pct']}%</b> · ROC-AUC: <b>{zd_res['roc_auc']}</b><br/><br/>"
                f"<b>2. Adversarial Evasion Robustness:</b><br/>"
                f"• Overall Robustness Score: <b>{adv_res['overall_robustness_score_pct']}%</b><br/>"
                f"• Initially Detected Malicious Flows: {adv_res['initially_detected']}/{adv_res['samples_tested']}<br/><br/>"
                f"<b>3. Statistical Feature Drift (PSI + KS):</b><br/>"
                f"• Status: <b>{drift_res['overall_status']}</b> (Mean PSI: {drift_res['mean_psi']}, Drifted: {drift_res['drifted_features_count']}/{drift_res['features_analyzed']})"
            )
        except Exception as exc:
            QMessageBox.warning(self, "Zero-Day & Drift Audit Failed", str(exc))
