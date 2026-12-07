import json
from typing import Optional, List, Dict, Any

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QComboBox, QProgressBar, QMessageBox, QSplitter, QFrame,
    QSizePolicy, QScrollArea, QTabWidget,
)
from PySide6.QtCore import Qt, QThreadPool, Signal
from PySide6.QtGui import QColor

from app.database.session import SessionLocal
from app.models.entities import Alert, ModelVersion
from desktop.services.explainability_service import ExplainabilityService
from desktop.services.model_service import ModelService
from desktop.widgets.chart_widgets import HorizontalBarChart
from desktop.widgets.glass import GlassInspectorPanel, GlassEvidenceCard, GlassBadge
from desktop.theme import MATERIALS
from desktop.workers import AsyncWorker


class ExplainabilityView(QWidget):
    job_status_changed = Signal(object)

    """
    SHAP Feature Attribution & Model Explainability Engine.
    Interprets detection model decisions on actual alert flow records.
    Strictly distinguishes genuine Shapley additive explanations (SHAP TreeExplainer/LinearExplainer)
    from fallback heuristic feature sensitivity.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.threadpool = QThreadPool.globalInstance()
        self._init_ui()
        self.refresh_models()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(14, 12, 14, 14)
        main_layout.setSpacing(10)

        # -------------------------------------------------------------
        # Header Control Strip (Compact Analysis Toolbar)
        # -------------------------------------------------------------
        header_card = GlassInspectorPanel(material="regular")
        hc_layout = QVBoxLayout(header_card)
        hc_layout.setContentsMargins(12, 8, 12, 8)
        hc_layout.setSpacing(6)

        r1 = QHBoxLayout()
        v_title = QVBoxLayout()
        v_title.setSpacing(2)
        lbl_title = QLabel("SHAP FEATURE ATTRIBUTION & MODEL EXPLAINABILITY")
        lbl_title.setStyleSheet("font-family: monospace; font-size: 11px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        lbl_sub = QLabel("Quantifies feature contributions to intrusion classifications using Shapley additive values")
        lbl_sub.setStyleSheet("color: #94a3b8; font-size: 10px;")
        v_title.addWidget(lbl_title)
        v_title.addWidget(lbl_sub)
        r1.addLayout(v_title, stretch=1)

        self.lbl_method_badge = GlassBadge("ATTRIBUTION: UNTESTED", category="custody", variant="unverified")
        r1.addWidget(self.lbl_method_badge)
        hc_layout.addLayout(r1)

        # Selector Row: Model + Alert Record + Actions (Compact Toolbar)
        r2 = QHBoxLayout()
        r2.setSpacing(8)

        lbl_m = QLabel("Model:")
        lbl_m.setStyleSheet("font-family: monospace; font-size: 10px; color: #94a3b8;")
        r2.addWidget(lbl_m)
        self.combo_models = QComboBox()
        self.combo_models.setMinimumWidth(180)
        r2.addWidget(self.combo_models, 1)

        lbl_a = QLabel("Target Alert:")
        lbl_a.setStyleSheet("font-family: monospace; font-size: 10px; color: #94a3b8;")
        r2.addWidget(lbl_a)
        self.combo_alerts = QComboBox()
        self.combo_alerts.setMinimumWidth(240)
        r2.addWidget(self.combo_alerts, 2)

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.setObjectName("quietAction")
        self.btn_refresh.clicked.connect(self.refresh_models)
        r2.addWidget(self.btn_refresh)

        self.btn_explain = QPushButton("Compute SHAP Attributions")
        self.btn_explain.setObjectName("actionButton")
        self.btn_explain.clicked.connect(self._on_compute_shap)
        r2.addWidget(self.btn_explain)

        hc_layout.addLayout(r2)
        main_layout.addWidget(header_card)

        # Structured Explanation Metadata Bar (Populated upon computation)
        self.card_meta = GlassInspectorPanel(material="subsurface")
        meta_layout = QHBoxLayout(self.card_meta)
        meta_layout.setContentsMargins(10, 5, 10, 5)
        meta_layout.setSpacing(12)

        self.lbl_meta_model = QLabel("Model: —")
        self.lbl_meta_model.setStyleSheet("font-family: monospace; font-size: 9px; color: #38bdf8;")
        meta_layout.addWidget(self.lbl_meta_model)

        self.lbl_meta_record = QLabel("Target: —")
        self.lbl_meta_record.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_secondary};")
        meta_layout.addWidget(self.lbl_meta_record)

        self.lbl_meta_pred_val = QLabel("Prediction: —")
        self.lbl_meta_pred_val.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.hypothesis_supported}; font-weight: bold;")
        meta_layout.addWidget(self.lbl_meta_pred_val)

        self.lbl_meta_confidence = QLabel("Confidence: —")
        self.lbl_meta_confidence.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.violet_ai};")
        meta_layout.addWidget(self.lbl_meta_confidence)

        self.lbl_meta_method = QLabel("Method: Not Evaluated")
        self.lbl_meta_method.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_muted};")
        meta_layout.addWidget(self.lbl_meta_method)

        self.lbl_meta_samples = QLabel("Samples: 0")
        self.lbl_meta_samples.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_muted};")
        meta_layout.addWidget(self.lbl_meta_samples)

        main_layout.addWidget(self.card_meta)

        # Causal Disclaimer Banner
        self.lbl_disclaimer = QLabel(
            "Methodological Rigor: Feature attributions represent marginal additive contributions to model predictions (Shapley additive explanations), NOT verified empirical or causal proof."
        )
        self.lbl_disclaimer.setWordWrap(True)
        self.lbl_disclaimer.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 9px; font-family: monospace; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; border-radius: 4px; padding: 4px 8px;")
        main_layout.addWidget(self.lbl_disclaimer)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedHeight(4)
        main_layout.addWidget(self.progress_bar)

        # -------------------------------------------------------------
        # Main Splitter: Global Feature Importance vs Local Instance Attribution
        # -------------------------------------------------------------
        self.splitter = QSplitter(Qt.Horizontal)
        splitter = self.splitter
        splitter.setHandleWidth(6)
        splitter.setStyleSheet(f"QSplitter::handle {{ background: {MATERIALS.edge_border}; }} QSplitter::handle:hover {{ background: {MATERIALS.accent}; }}")

        # Left Box: Global Feature Importance
        self.left_box = QGroupBox("Global Feature Importance (Mean |SHAP| Value)")
        self.left_box.setStyleSheet(f"QGroupBox {{ font-family: monospace; font-size: 10px; font-weight: bold; color: {MATERIALS.text_primary}; }}")
        left_layout = QVBoxLayout(self.left_box)
        left_layout.setContentsMargins(8, 6, 8, 8)
        left_layout.setSpacing(6)

        self.lbl_global_meta = QLabel("No model evaluated. Select a model to inspect global rankings.")
        self.lbl_global_meta.setStyleSheet("font-family: monospace; font-size: 9px; color: #64748b;")
        left_layout.addWidget(self.lbl_global_meta)

        # Scrollable Chart Canvas to eliminate large blank spaces and prevent clipping
        chart_scroll = QScrollArea()
        chart_scroll.setWidgetResizable(True)
        chart_scroll.setStyleSheet("border: none; background: transparent;")

        self.chart_global = HorizontalBarChart()
        chart_scroll.setWidget(self.chart_global)
        left_layout.addWidget(chart_scroll, 1)

        splitter.addWidget(self.left_box)

        # Right Box: Local Instance Attribution for Selected Alert
        self.right_box = QGroupBox("Instance-Level Prediction Breakdown & Counterfactuals")
        self.right_box.setStyleSheet(f"QGroupBox {{ font-family: monospace; font-size: 10px; font-weight: bold; color: {MATERIALS.text_primary}; }}")
        right_layout = QVBoxLayout(self.right_box)
        right_layout.setContentsMargins(8, 6, 8, 8)
        right_layout.setSpacing(6)

        # Instance Prediction Header Badge
        inst_meta = QHBoxLayout()
        self.lbl_inst_pred = QLabel("Target: No alert selected")
        self.lbl_inst_pred.setStyleSheet(f"font-family: monospace; font-size: 10px; color: {MATERIALS.accent}; font-weight: bold;")
        inst_meta.addWidget(self.lbl_inst_pred)
        inst_meta.addStretch(1)
        self.lbl_inst_conf = QLabel("Confidence: —")
        self.lbl_inst_conf.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.hypothesis_supported};")
        inst_meta.addWidget(self.lbl_inst_conf)
        right_layout.addLayout(inst_meta)

        self.tabs_instance = QTabWidget()

        # Tab 1: SHAP Local Attribution
        tab_shap = QWidget()
        ts_layout = QVBoxLayout(tab_shap)
        ts_layout.setContentsMargins(4, 4, 4, 4)
        ts_layout.setSpacing(4)

        self.table_local = QTableWidget()
        self.table_local.setColumnCount(4)
        self.table_local.setHorizontalHeaderLabels(["Feature Name", "Observed Value", "SHAP Impact", "Direction"])
        lh = self.table_local.horizontalHeader()
        lh.setFixedHeight(24)
        lh.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; }")
        lh.setSectionResizeMode(0, QHeaderView.Stretch)
        lh.setSectionResizeMode(1, QHeaderView.Interactive)
        lh.setSectionResizeMode(2, QHeaderView.Interactive)
        lh.setSectionResizeMode(3, QHeaderView.Interactive)
        self.table_local.setColumnWidth(1, 110)
        self.table_local.setColumnWidth(2, 100)
        self.table_local.setColumnWidth(3, 115)
        self.table_local.verticalHeader().setVisible(False)
        self.table_local.setAlternatingRowColors(True)
        ts_layout.addWidget(self.table_local)
        self.tabs_instance.addTab(tab_shap, "SHAP Attribution")

        # Tab 2: Counterfactual Explainability (CF-XAI)
        tab_cf = QWidget()
        tcf_layout = QVBoxLayout(tab_cf)
        tcf_layout.setContentsMargins(4, 4, 4, 4)
        tcf_layout.setSpacing(4)

        self.lbl_cf_insight = QLabel("Select an alert and compute explanations to evaluate actionable counterfactual perturbations.")
        self.lbl_cf_insight.setWordWrap(True)
        self.lbl_cf_insight.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 9px; font-family: monospace; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; border-radius: 3px; padding: 5px 8px;")
        tcf_layout.addWidget(self.lbl_cf_insight)

        self.table_counterfactual = QTableWidget()
        self.table_counterfactual.setColumnCount(5)
        self.table_counterfactual.setHorizontalHeaderLabels([
            "Actionable Feature", "Observed Value", "Target Value (BENIGN)", "Required Delta", "Action Direction"
        ])
        cf_h = self.table_counterfactual.horizontalHeader()
        cf_h.setFixedHeight(24)
        cf_h.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; font-size: 9px; }")
        cf_h.setSectionResizeMode(0, QHeaderView.Stretch)
        cf_h.setSectionResizeMode(1, QHeaderView.Interactive)
        cf_h.setSectionResizeMode(2, QHeaderView.Interactive)
        cf_h.setSectionResizeMode(3, QHeaderView.Interactive)
        cf_h.setSectionResizeMode(4, QHeaderView.Interactive)
        self.table_counterfactual.setColumnWidth(1, 100)
        self.table_counterfactual.setColumnWidth(2, 120)
        self.table_counterfactual.setColumnWidth(3, 100)
        self.table_counterfactual.setColumnWidth(4, 150)
        self.table_counterfactual.verticalHeader().setVisible(False)
        self.table_counterfactual.setAlternatingRowColors(True)
        tcf_layout.addWidget(self.table_counterfactual)
        self.tabs_instance.addTab(tab_cf, "Counterfactual (CF-XAI)")

        right_layout.addWidget(self.tabs_instance, 1)

        splitter.addWidget(self.right_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)
        splitter.setSizes([450, 450])

        main_layout.addWidget(splitter, 1)

    def update_theme(self):
        self.lbl_meta_record.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_secondary};")
        self.lbl_meta_pred_val.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.hypothesis_supported}; font-weight: bold;")
        self.lbl_meta_confidence.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.violet_ai};")
        self.lbl_meta_method.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_muted};")
        self.lbl_meta_samples.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.text_muted};")
        self.lbl_disclaimer.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 9px; font-family: monospace; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; border-radius: 4px; padding: 4px 8px;")
        self.splitter.setStyleSheet(f"QSplitter::handle {{ background: {MATERIALS.edge_border}; }} QSplitter::handle:hover {{ background: {MATERIALS.accent}; }}")
        self.left_box.setStyleSheet(f"QGroupBox {{ font-family: monospace; font-size: 10px; font-weight: bold; color: {MATERIALS.text_primary}; }}")
        self.right_box.setStyleSheet(f"QGroupBox {{ font-family: monospace; font-size: 10px; font-weight: bold; color: {MATERIALS.text_primary}; }}")
        self.lbl_inst_pred.setStyleSheet(f"font-family: monospace; font-size: 10px; color: {MATERIALS.accent}; font-weight: bold;")
        self.lbl_inst_conf.setStyleSheet(f"font-family: monospace; font-size: 9px; color: {MATERIALS.hypothesis_supported};")
        self.lbl_cf_insight.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 9px; font-family: monospace; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; border-radius: 3px; padding: 5px 8px;")
        self.chart_global.update()

    def refresh_models(self):
        """Refreshes available models and persisted alerts from SQLite."""
        models = ModelService.list_models()
        self.combo_models.clear()
        for m in models:
            self.combo_models.addItem(f"{m.name} ({m.algorithm})", m.id)

        db = SessionLocal()
        try:
            alerts = db.query(Alert).order_by(Alert.timestamp.desc()).limit(50).all()
            self.combo_alerts.clear()
            for a in alerts:
                uid = f"EVT-{a.id[:8].upper()}"
                src = f"{a.src_ip}:{a.src_port}" if a.src_ip else "—"
                cat = a.attack_category or "Unknown"
                self.combo_alerts.addItem(f"{uid} · {cat} ({src})", a.id)
        finally:
            db.close()

        if not models:
            self.lbl_global_meta.setText("No trained models available. Train a model in Model Training tab first.")
        elif self.combo_alerts.count() == 0:
            self.lbl_inst_pred.setText("No alert records available to inspect.")

    def _run_dual_explanation(self, model_id: str, alert_id: Optional[str]) -> Dict[str, Any]:
        res = ExplainabilityService.compute_shap_explanations(
            model_id=model_id,
            alert_id=alert_id,
            sample_size=40,
        )
        if alert_id:
            try:
                cf = ExplainabilityService.compute_counterfactual(model_id=model_id, alert_id=alert_id)
                res["counterfactual"] = cf
            except Exception as e:
                res["counterfactual"] = {"error": str(e)}
        return res

    def _on_compute_shap(self):
        model_id = self.combo_models.currentData()
        if not model_id:
            QMessageBox.warning(self, "Model Required", "Please select or train a model first in the Model Training tab.")
            return

        alert_id = self.combo_alerts.currentData()
        self.btn_explain.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.job_status_changed.emit("COMPUTING SHAP")

        worker = AsyncWorker(
            self._run_dual_explanation,
            model_id=model_id,
            alert_id=alert_id,
        )
        worker.signals.finished.connect(self._on_shap_finished)
        worker.signals.error.connect(self._on_shap_error)
        self.threadpool.start(worker)

    def _on_shap_finished(self, result: Dict[str, Any]):
        self.btn_explain.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.job_status_changed.emit(None)

        method = result.get("method", "SHAP")
        is_genuine = result.get("is_genuine_shap", False)
        samples = result.get("evaluated_samples", 0)
        model_name = result.get("model_name", "Trained Model")
        alert_uid = result.get("alert_uid", "Selected Record")
        pred_class = result.get("prediction", "Unknown")
        confidence = result.get("confidence")

        # Distinguish actual SHAP from fallback explanation
        if is_genuine:
            self.lbl_method_badge.set_badge(f"✓ {method.upper()}", category="custody", variant="verified")
        else:
            self.lbl_method_badge.set_badge("▲ HEURISTIC FEATURE SENSITIVITY (FALLBACK)", category="severity", variant="medium")

        if hasattr(self, "lbl_meta_model"):
            self.lbl_meta_model.setText(f"Model: {model_name}")
            self.lbl_meta_record.setText(f"Target: {alert_uid}")
            self.lbl_meta_pred_val.setText(f"Prediction: {pred_class}")
            conf_display = f"Confidence: {confidence:.1%}" if confidence is not None else "Confidence: Stored"
            self.lbl_meta_confidence.setText(conf_display)
            method_desc = f"SHAP ({method})" if is_genuine else "Heuristic Sensitivity (Fallback)"
            self.lbl_meta_method.setText(f"Method: {method_desc}")
            self.lbl_meta_samples.setText(f"Background: {samples} samples" if samples else "Background: 0")

        self.left_box.setTitle(f"Global Feature Importance ({method}) · [{samples} Samples]")
        self.lbl_global_meta.setText(f"Evaluated on {samples} genuine records using {model_name}.")

        self.right_box.setTitle(f"Instance-Level Prediction Breakdown ({alert_uid})")
        conf_str = f"Confidence: {confidence:.1%}" if confidence is not None else "Confidence: Stored Prediction"
        self.lbl_inst_pred.setText(f"Target: {alert_uid} · Classification: {pred_class}")
        self.lbl_inst_conf.setText(conf_str)

        # Global Importance Chart
        global_imp = result.get("global_importance", [])
        bars = []
        for item in global_imp:
            bars.append({
                "label": item["feature"],
                "value": item["importance_pct"],
                "color": "#f43f5e" if item["importance_pct"] > 20 else "#06b6d4",
                "sublabel": f"{item['mean_shap']:.3f}",
            })
        self.chart_global.set_data(bars)

        # Local Instance Table
        local_items = result.get("sample_instance_explanation", [])
        self.table_local.setRowCount(len(local_items))
        for r_idx, item in enumerate(local_items):
            feat_name = item["feature"]
            raw_val = item.get("observed_value", item.get("feature_value", 0.0))
            sv = item["shap_value"]
            impact = item["impact"]

            item_f = QTableWidgetItem(feat_name)
            item_f.setForeground(QColor("#f8fafc"))
            item_f.setToolTip(feat_name)

            # Format observed value cleanly
            val_str = f"{raw_val:,.2f}" if isinstance(raw_val, (int, float)) else str(raw_val)
            item_v = QTableWidgetItem(val_str)
            item_v.setForeground(QColor("#94a3b8"))

            score_str = f"+{sv:.3f}" if sv > 0 else f"{sv:.3f}"
            item_s = QTableWidgetItem(score_str)
            item_s.setForeground(QColor("#f43f5e" if sv > 0 else "#10b981"))

            impact_str = "Increases Risk" if impact == "increases_risk" else "Reduces Risk"
            item_i = QTableWidgetItem(impact_str)
            item_i.setForeground(QColor("#f87171" if impact == "increases_risk" else "#34d399"))

            self.table_local.setItem(r_idx, 0, item_f)
            self.table_local.setItem(r_idx, 1, item_v)
            self.table_local.setItem(r_idx, 2, item_s)
            self.table_local.setItem(r_idx, 3, item_i)

        # Populate Counterfactual Analysis (CF-XAI) Tab
        cf_data = result.get("counterfactual", {})
        if "error" in cf_data:
            self.lbl_cf_insight.setText(f"Counterfactual calculation unavailable: {cf_data['error']}")
            self.table_counterfactual.setRowCount(0)
        elif cf_data:
            target_cls = cf_data.get("target_class", "BENIGN")
            is_already = cf_data.get("is_already_target", False)
            insight = cf_data.get("forensic_insight", "")
            dist = cf_data.get("distance_metric", 0.0)

            if is_already:
                self.lbl_cf_insight.setText(f"✓ Target Class: {target_cls} | Distance: 0.00 — Flow telemetry already sits inside the {target_cls} boundary.")
            else:
                self.lbl_cf_insight.setText(f"🎯 Target Boundary: {target_cls} | Perturbation Distance: {dist:.2f} — {insight}")

            shifts = cf_data.get("perturbations", [])
            self.table_counterfactual.setRowCount(len(shifts))
            for idx, s in enumerate(shifts):
                feat_item = QTableWidgetItem(s["feature"])
                feat_item.setForeground(QColor("#f8fafc"))

                orig_item = QTableWidgetItem(f"{s['original_value']:,.2f}")
                orig_item.setForeground(QColor("#94a3b8"))

                cf_item = QTableWidgetItem(f"{s['counterfactual_value']:,.2f}")
                cf_item.setForeground(QColor("#38bdf8"))

                delta_val = s["delta"]
                delta_str = f"{delta_val:+,.2f}"
                delta_item = QTableWidgetItem(delta_str)
                delta_item.setForeground(QColor("#f43f5e" if delta_val > 0 else "#10b981"))

                dir_item = QTableWidgetItem(s.get("direction", "").replace("_", " ").title())
                dir_item.setForeground(QColor("#a78bfa"))

                self.table_counterfactual.setItem(idx, 0, feat_item)
                self.table_counterfactual.setItem(idx, 1, orig_item)
                self.table_counterfactual.setItem(idx, 2, cf_item)
                self.table_counterfactual.setItem(idx, 3, delta_item)
                self.table_counterfactual.setItem(idx, 4, dir_item)

        QMessageBox.information(
            self,
            "Attribution & Counterfactual Complete",
            f"Successfully computed SHAP attributions and Counterfactual analysis using {method}.\n"
            f"Target: {alert_uid}\nPrediction: {pred_class}"
        )

    def _on_shap_error(self, err_msg: str):
        self.btn_explain.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.job_status_changed.emit(None)
        self.lbl_method_badge.set_badge("✕ ATTRIBUTION FAILED", category="severity", variant="critical")
        QMessageBox.warning(self, "Attribution Error", f"SHAP calculation could not be completed:\n{err_msg}")
