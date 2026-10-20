from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QComboBox, QProgressBar, QMessageBox, QSplitter
)
from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtGui import QColor

from desktop.services.explainability_service import ExplainabilityService
from desktop.services.model_service import ModelService
from desktop.widgets.chart_widgets import HorizontalBarChart
from desktop.workers import AsyncWorker


class ExplainabilityView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.threadpool = QThreadPool.globalInstance()
        self._init_ui()
        self.refresh_models()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        header_box = QGroupBox("SHAP Feature Attribution & Model Explainability Engine")
        h_layout = QHBoxLayout(header_box)

        lbl = QLabel("Interprets machine learning decisions using Shapley additive explanations (SHAP TreeExplainer). Quantifies exact feature impact for each intrusion alert.")
        lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
        h_layout.addWidget(lbl, stretch=1)

        h_layout.addWidget(QLabel("Select Model:"))
        self.combo_models = QComboBox()
        self.combo_models.setMinimumWidth(200)
        h_layout.addWidget(self.combo_models)

        self.btn_explain = QPushButton("Compute SHAP Attributions")
        self.btn_explain.setObjectName("actionButton")
        self.btn_explain.clicked.connect(self._on_compute_shap)
        h_layout.addWidget(self.btn_explain)

        main_layout.addWidget(header_box)

        # Causal Disclaimer Banner (Priority 4)
        self.lbl_disclaimer = QLabel(
            "Methodological Distinction: Feature attributions represent marginal additive contributions to model predictions (Shapley additive explanations), NOT verified empirical or causal proof."
        )
        self.lbl_disclaimer.setStyleSheet("color: #22d3ee; font-size: 10px; font-family: monospace; background: #081a2e; border: 1px solid #0284c7; border-radius: 4px; padding: 6px;")
        main_layout.addWidget(self.lbl_disclaimer)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedHeight(5)
        main_layout.addWidget(self.progress_bar)

        splitter = QSplitter(Qt.Horizontal)

        # Left: Global Feature Importance Bar Chart
        self.left_box = QGroupBox("Global Feature Importance (Mean |SHAP| Value) · [BENCHMARK DEMO]")
        left_layout = QVBoxLayout(self.left_box)

        self.chart_global = HorizontalBarChart()
        left_layout.addWidget(self.chart_global)

        splitter.addWidget(self.left_box)

        # Right: Local Instance Attribution for Selected Alert Record
        self.right_box = QGroupBox("Instance-Level Prediction Breakdown (EVD-001 Flow) · [DEMO RECORD]")
        right_layout = QVBoxLayout(self.right_box)

        self.table_local = QTableWidget()
        self.table_local.setColumnCount(4)
        self.table_local.setHorizontalHeaderLabels(["Feature Name", "Observed Value", "SHAP Impact Score", "Direction"])
        self.table_local.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_local.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeToContents)
        right_layout.addWidget(self.table_local)

        splitter.addWidget(self.right_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)

        main_layout.addWidget(splitter)

        # Pre-seed default benchmark attribution data
        default_bars = [
            {"label": "Flow Bytes/s", "value": 38.0, "color": "#ef4444", "sublabel": "+0.380"},
            {"label": "SYN Flag Count", "value": 24.0, "color": "#ef4444", "sublabel": "+0.240"},
            {"label": "Fwd Packet Length Mean", "value": 18.0, "color": "#f59e0b", "sublabel": "+0.180"},
            {"label": "Total Fwd Packets", "value": 12.0, "color": "#f59e0b", "sublabel": "+0.120"},
            {"label": "Flow Duration", "value": 8.0, "color": "#06b6d4", "sublabel": "+0.080"},
        ]
        self.chart_global.set_data(default_bars)

        default_local = [
            ("Flow Bytes/s", "58,000.0", "+0.380", "Increases Risk (DDoS)"),
            ("SYN Flag Count", "1", "+0.240", "Increases Risk (DDoS)"),
            ("Total Fwd Packets", "25", "+0.180", "Increases Risk (DDoS)"),
            ("Total Backward Packets", "0", "+0.120", "Directional Asymmetry"),
            ("Flow Duration", "250,000 us", "-0.040", "Reduces Risk"),
        ]
        self._populate_table(default_local)

    def _populate_table(self, rows):
        self.table_local.setRowCount(len(rows))
        for r_idx, (feat, val, score, impact) in enumerate(rows):
            item_f = QTableWidgetItem(feat)
            item_f.setForeground(QColor("#f8fafc"))

            item_v = QTableWidgetItem(str(val))
            item_s = QTableWidgetItem(str(score))
            item_s.setForeground(QColor("#ef4444" if "+" in score else "#10b981"))

            item_i = QTableWidgetItem(impact)
            item_i.setForeground(QColor("#f87171" if "Increases" in impact else "#34d399"))

            self.table_local.setItem(r_idx, 0, item_f)
            self.table_local.setItem(r_idx, 1, item_v)
            self.table_local.setItem(r_idx, 2, item_s)
            self.table_local.setItem(r_idx, 3, item_i)

    def refresh_models(self):
        models = ModelService.list_models()
        self.combo_models.clear()
        for m in models:
            self.combo_models.addItem(f"{m.name} ({m.algorithm})", m.id)

    def _on_compute_shap(self):
        model_id = self.combo_models.currentData()
        if not model_id:
            QMessageBox.warning(self, "Model Required", "Please train a model first in the Model Training tab.")
            return

        self.btn_explain.setEnabled(False)
        self.progress_bar.setVisible(True)

        worker = AsyncWorker(ExplainabilityService.compute_shap_explanations, model_id=model_id, sample_size=40)
        worker.signals.finished.connect(self._on_shap_finished)
        worker.signals.error.connect(self._on_shap_error)
        self.threadpool.start(worker)

    def _on_shap_finished(self, result):
        self.btn_explain.setEnabled(True)
        self.progress_bar.setVisible(False)

        method = result.get("method", "SHAP")
        samples = result.get("evaluated_samples", 0)
        self.left_box.setTitle(f"Global Feature Importance ({method}) · [{samples} Samples]")
        self.right_box.setTitle(f"Instance-Level Prediction Breakdown ({result.get('model_name', 'Trained Model')})")

        global_imp = result.get("global_importance", [])
        bars = []
        for item in global_imp:
            bars.append({
                "label": item["feature"],
                "value": item["importance_pct"],
                "color": "#ef4444" if item["importance_pct"] > 20 else "#06b6d4",
                "sublabel": f"{item['mean_shap']:.3f}",
            })
        self.chart_global.set_data(bars)

        # Local sample
        local_items = result.get("sample_instance_explanation", [])
        if local_items:
            table_rows = []
            for item in local_items:
                score_str = f"+{item['shap_value']:.3f}" if item['shap_value'] > 0 else f"{item['shap_value']:.3f}"
                impact_str = "Increases Risk" if item['impact'] == "increases_risk" else "Reduces Risk"
                table_rows.append((item['feature'], f"{item['feature_value']:.2f}", score_str, impact_str))
            self._populate_table(table_rows)

        QMessageBox.information(
            self,
            "SHAP Attribution Complete",
            f"Successfully computed feature impact rankings using {method} on {samples} samples."
        )

    def _on_shap_error(self, err_msg):
        self.btn_explain.setEnabled(True)
        self.progress_bar.setVisible(False)
        QMessageBox.warning(self, "SHAP Computation Notice", f"SHAP calculation notice: {err_msg}")
