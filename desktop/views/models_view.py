import json
import os
from typing import Optional, List, Dict, Any

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QComboBox, QSpinBox, QDoubleSpinBox, QMessageBox, QProgressBar, QSplitter,
    QScrollArea, QFrame, QSizePolicy
)
from PySide6.QtCore import Qt, QThreadPool, Signal
from PySide6.QtGui import QColor, QFont

from desktop.services.model_service import ModelService
from desktop.services.dataset_service import DatasetService
from desktop.widgets.chart_widgets import ConfusionMatrixWidget
from desktop.widgets.glass import GlassEvidenceCard, GlassInspectorPanel
from desktop.theme import MATERIALS
from desktop.workers import AsyncWorker


class ModelsView(QWidget):
    job_status_changed = Signal(object)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.threadpool = QThreadPool.globalInstance()
        self._is_training = False
        self._init_ui()
        self.refresh_models()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(12, 10, 12, 12)
        main_layout.setSpacing(8)

        # -------------------------------------------------------------
        # 1. Top Compact Training Configuration Toolbar
        # -------------------------------------------------------------
        train_box = GlassInspectorPanel(material="regular")
        train_layout = QVBoxLayout(train_box)
        train_layout.setContentsMargins(10, 8, 10, 8)
        train_layout.setSpacing(6)

        # Row 1: Header Eyebrow + Leak-free Badge
        h_head = QHBoxLayout()
        lbl_head = QLabel("SUPERVISED ML DETECTION PIPELINE & LEAK-FREE TRAINING")
        lbl_head.setStyleSheet("color: #38bdf8; font-size: 10px; font-weight: bold; font-family: monospace; letter-spacing: 0.5px;")
        h_head.addWidget(lbl_head)
        h_head.addStretch(1)

        self.lbl_train_badge = QLabel("LEAK-FREE (SPLIT BEFORE FIT)")
        self.lbl_train_badge.setStyleSheet(
            f"color: {MATERIALS.hypothesis_supported}; background: {MATERIALS.hypothesis_supported_bg}; "
            f"border: 1px solid {MATERIALS.hypothesis_supported_border}; "
            "padding: 2px 7px; border-radius: 3px; font-size: 9px; font-family: monospace; font-weight: bold;"
        )
        h_head.addWidget(self.lbl_train_badge)
        train_layout.addLayout(h_head)

        # Row 2: Contextual Horizontal Controls Toolbar
        cfg_row = QHBoxLayout()
        cfg_row.setSpacing(8)

        # Dataset selector
        lbl_d = QLabel("Dataset:")
        lbl_d.setStyleSheet("color: #94a3b8; font-size: 9px; font-family: monospace; font-weight: 600;")
        cfg_row.addWidget(lbl_d)
        self.combo_dataset = QComboBox()
        self.combo_dataset.setMinimumWidth(180)
        self.combo_dataset.setStyleSheet("padding: 3px 6px; font-size: 9px; font-family: monospace;")
        self.combo_dataset.currentIndexChanged.connect(self._on_dataset_selection_changed)
        cfg_row.addWidget(self.combo_dataset, stretch=2)

        # Target Column Indicator (Readable feature name)
        lbl_tgt = QLabel("Target:")
        lbl_tgt.setStyleSheet("color: #64748b; font-size: 9px; font-family: monospace; font-weight: 600;")
        cfg_row.addWidget(lbl_tgt)
        self.lbl_target_col = QLabel("attack_cat")
        self.lbl_target_col.setStyleSheet(
            f"color: {MATERIALS.accent}; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; padding: 2px 6px; border-radius: 3px; font-size: 9px; font-family: monospace; font-weight: bold;"
        )
        cfg_row.addWidget(self.lbl_target_col)

        # Algorithm selector
        lbl_a = QLabel("Algorithm:")
        lbl_a.setStyleSheet("font-size: 9px; font-family: monospace; font-weight: 600;")
        cfg_row.addWidget(lbl_a)
        self.combo_algo = QComboBox()
        self.combo_algo.addItems(["random_forest", "neural_mlp", "logistic_regression"])
        self.combo_algo.setStyleSheet("padding: 3px 6px; font-size: 9px; font-family: monospace;")
        self.combo_algo.currentTextChanged.connect(self._on_algorithm_changed)
        cfg_row.addWidget(self.combo_algo, stretch=1)

        # Contextual Parameters for Random Forest
        self.widget_rf = QWidget()
        rf_layout = QHBoxLayout(self.widget_rf)
        rf_layout.setContentsMargins(0, 0, 0, 0)
        rf_layout.setSpacing(6)

        lbl_t = QLabel("Trees:")
        lbl_t.setStyleSheet("font-size: 9px; font-family: monospace;")
        rf_layout.addWidget(lbl_t)
        self.spin_trees = QSpinBox()
        self.spin_trees.setRange(10, 500)
        self.spin_trees.setValue(100)
        self.spin_trees.setMaximumWidth(60)
        self.spin_trees.setStyleSheet("padding: 2px 4px; font-size: 9px; font-family: monospace;")
        rf_layout.addWidget(self.spin_trees)

        lbl_dep = QLabel("Depth:")
        lbl_dep.setStyleSheet("font-size: 9px; font-family: monospace;")
        rf_layout.addWidget(lbl_dep)
        self.spin_depth = QSpinBox()
        self.spin_depth.setRange(3, 50)
        self.spin_depth.setValue(12)
        self.spin_depth.setMaximumWidth(50)
        self.spin_depth.setStyleSheet("padding: 2px 4px; font-size: 9px; font-family: monospace;")
        rf_layout.addWidget(self.spin_depth)
        cfg_row.addWidget(self.widget_rf)

        # Contextual Parameters for Logistic Regression
        self.widget_lr = QWidget()
        lr_layout = QHBoxLayout(self.widget_lr)
        lr_layout.setContentsMargins(0, 0, 0, 0)
        lr_layout.setSpacing(6)

        lbl_c = QLabel("Reg C:")
        lbl_c.setStyleSheet("font-size: 9px; font-family: monospace;")
        lr_layout.addWidget(lbl_c)
        self.spin_reg_c = QDoubleSpinBox()
        self.spin_reg_c.setRange(0.01, 100.0)
        self.spin_reg_c.setSingleStep(0.5)
        self.spin_reg_c.setValue(1.0)
        self.spin_reg_c.setMaximumWidth(60)
        self.spin_reg_c.setStyleSheet("padding: 2px 4px; font-size: 9px; font-family: monospace;")
        lr_layout.addWidget(self.spin_reg_c)

        lbl_iter = QLabel("Max Iter:")
        lbl_iter.setStyleSheet("font-size: 9px; font-family: monospace;")
        lr_layout.addWidget(lbl_iter)
        self.spin_max_iter = QSpinBox()
        self.spin_max_iter.setRange(100, 5000)
        self.spin_max_iter.setSingleStep(100)
        self.spin_max_iter.setValue(1000)
        self.spin_max_iter.setMaximumWidth(60)
        self.spin_max_iter.setStyleSheet("padding: 2px 4px; font-size: 9px; font-family: monospace;")
        lr_layout.addWidget(self.spin_max_iter)

        self.widget_lr.setVisible(False)
        cfg_row.addWidget(self.widget_lr)

        # Test Split
        lbl_s = QLabel("Test Split:")
        lbl_s.setStyleSheet("font-size: 9px; font-family: monospace;")
        cfg_row.addWidget(lbl_s)
        self.spin_split = QDoubleSpinBox()
        self.spin_split.setRange(0.1, 0.4)
        self.spin_split.setSingleStep(0.05)
        self.spin_split.setValue(0.20)
        self.spin_split.setMaximumWidth(55)
        self.spin_split.setStyleSheet("padding: 2px 4px; font-size: 9px; font-family: monospace;")
        cfg_row.addWidget(self.spin_split)

        # Train button
        self.btn_train = QPushButton("Train Detection Model")
        self.btn_train.setStyleSheet("padding: 4px 14px; font-size: 10px; font-weight: bold; background: #0284c7; color: #ffffff; border-radius: 3px;")
        self.btn_train.clicked.connect(self._on_start_training)
        cfg_row.addWidget(self.btn_train)

        train_layout.addLayout(cfg_row)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedHeight(3)
        self.progress_bar.setStyleSheet("QProgressBar { background: #0a0d10; border: none; } QProgressBar::chunk { background: #38bdf8; }")
        train_layout.addWidget(self.progress_bar)

        # Row 3: Live Dataset Status & Training Lifecycle State
        status_row = QHBoxLayout()
        status_row.setSpacing(12)

        self.lbl_dataset_status = QLabel("Selected Dataset: None · Records: 0 · Target: —")
        self.lbl_dataset_status.setStyleSheet("color: #cbd5e1; font-family: monospace; font-size: 9px;")
        status_row.addWidget(self.lbl_dataset_status, 1)

        self.lbl_train_status = QLabel("● Ready to train")
        self.lbl_train_status.setStyleSheet("color: #38bdf8; font-family: monospace; font-size: 9px; font-weight: 600;")
        status_row.addWidget(self.lbl_train_status)

        train_layout.addLayout(status_row)
        main_layout.addWidget(train_box)

        # -------------------------------------------------------------
        # 2. Main Splitter: Left (28% Registry) / Right (72% Evaluation)
        # -------------------------------------------------------------
        self.splitter = QSplitter(Qt.Horizontal)
        self.splitter.setHandleWidth(5)
        self.splitter.setStyleSheet("QSplitter::handle { background: #1a2333; } QSplitter::handle:hover { background: #38bdf8; }")

        # ---------------- Left Panel: Model Registry ----------------
        left_box = GlassEvidenceCard()
        left_layout = QVBoxLayout(left_box)
        left_layout.setContentsMargins(8, 8, 8, 8)
        left_layout.setSpacing(6)

        lbl_mod_title = QLabel("TRAINED MODEL REGISTRY")
        lbl_mod_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        left_layout.addWidget(lbl_mod_title)

        self.table_models = QTableWidget()
        self.table_models.setColumnCount(6)
        self.table_models.setHorizontalHeaderLabels([
            "Run ID", "Model Name", "Algorithm", "Dataset", "Status", "Created At"
        ])
        h = self.table_models.horizontalHeader()
        h.setFixedHeight(22)
        h.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; font-size: 9px; }")
        h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(1, QHeaderView.Stretch)
        h.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        self.table_models.setColumnHidden(3, True)
        self.table_models.setColumnHidden(5, True)
        self.table_models.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_models.setSelectionMode(QTableWidget.SingleSelection)
        self.table_models.setStyleSheet(
            f"QTableWidget {{ background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; font-size: 9px; font-family: monospace; }} "
            f"QTableWidget::item:selected {{ background: {MATERIALS.glass_active}; color: {MATERIALS.accent}; }}"
        )
        self.table_models.itemSelectionChanged.connect(self._on_model_selected)
        left_layout.addWidget(self.table_models)
        self.splitter.addWidget(left_box)

        # ---------------- Right Panel: Evaluation Workspace ----------------
        right_box = GlassEvidenceCard()
        right_layout = QVBoxLayout(right_box)
        right_layout.setContentsMargins(8, 8, 8, 8)
        right_layout.setSpacing(6)

        lbl_eval_title = QLabel("HELD-OUT EVALUATION METRICS & CLASS BREAKDOWN")
        lbl_eval_title.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #38bdf8; letter-spacing: 0.5px;")
        right_layout.addWidget(lbl_eval_title)

        self.right_scroll = QScrollArea()
        self.right_scroll.setWidgetResizable(True)
        self.right_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.right_scroll.setStyleSheet("border: none; background: transparent;")

        scroll_content = QWidget()
        sc_layout = QVBoxLayout(scroll_content)
        sc_layout.setContentsMargins(2, 2, 2, 2)
        sc_layout.setSpacing(8)

        # TOP: Structured Header Card (Model, Run ID, Eval ID, Dataset Identity, Provenance)
        self.frame_header = QFrame()
        self.frame_header.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 6px 8px;")
        fh_layout = QVBoxLayout(self.frame_header)
        fh_layout.setContentsMargins(4, 4, 4, 4)
        fh_layout.setSpacing(3)

        self.lbl_eval_model_title = QLabel("Evaluated Model: None Selected")
        self.lbl_eval_model_title.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 10px; font-weight: bold; font-family: monospace;")
        fh_layout.addWidget(self.lbl_eval_model_title)

        self.lbl_eval_lineage = QLabel("Run ID: — · Evaluation ID: — · Created: —")
        self.lbl_eval_lineage.setStyleSheet(f"color: {MATERIALS.text_muted}; font-size: 9px; font-family: monospace;")
        fh_layout.addWidget(self.lbl_eval_lineage)

        self.lbl_eval_dataset_info = QLabel("Dataset: — · Held-Out Test Split: 0 samples (zero leakage)")
        self.lbl_eval_dataset_info.setStyleSheet(f"color: {MATERIALS.text_secondary}; font-size: 9px; font-family: monospace;")
        fh_layout.addWidget(self.lbl_eval_dataset_info)

        self.lbl_eval_warning = QLabel("")
        self.lbl_eval_warning.setWordWrap(True)
        self.lbl_eval_warning.setStyleSheet(f"color: {MATERIALS.hypothesis_unresolved}; background: {MATERIALS.hypothesis_unresolved_bg}; border: 1px solid {MATERIALS.hypothesis_unresolved_border}; border-radius: 3px; padding: 4px 6px; font-size: 9px; font-family: monospace;")
        self.lbl_eval_warning.setVisible(False)
        fh_layout.addWidget(self.lbl_eval_warning)

        # Live Running Indicator Banner (Active during training)
        self.banner_training = QLabel("⏳ TRAINING IN PROGRESS: Model training is currently executing in background thread... New evaluation metrics will appear here once complete.")
        self.banner_training.setStyleSheet(f"color: {MATERIALS.accent}; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; border-radius: 3px; padding: 5px 8px; font-size: 9px; font-family: monospace; font-weight: bold;")
        self.banner_training.setVisible(False)
        fh_layout.addWidget(self.banner_training)

        sc_layout.addWidget(self.frame_header)

        # NEXT: Metrics KPI Strip (Compact row of 6 pills, no horizontal overflow)
        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(6)
        self.lbl_acc = self._create_metric_pill("Accuracy", "—", "#10b981")
        self.lbl_roc = self._create_metric_pill("ROC-AUC", "—", "#06b6d4")
        self.lbl_f1 = self._create_metric_pill("F1-Macro", "—", "#22d3ee")
        self.lbl_prec = self._create_metric_pill("Precision", "—", "#f59e0b")
        self.lbl_rec = self._create_metric_pill("Recall", "—", "#a855f7")
        self.lbl_fpr = self._create_metric_pill("FPR", "—", "#ef4444")

        for p in [self.lbl_acc, self.lbl_roc, self.lbl_f1, self.lbl_prec, self.lbl_rec, self.lbl_fpr]:
            p.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
            metrics_row.addWidget(p)
        sc_layout.addLayout(metrics_row)

        # MIDDLE: Balanced Two-Column Layout (Left = Per-Class Table / Right = Confusion Matrix)
        eval_split_row = QHBoxLayout()
        eval_split_row.setSpacing(8)

        # Left Column: Per-Class Performance Table
        v_class = QVBoxLayout()
        v_class.setSpacing(4)
        lbl_pc_title = QLabel("PER-CLASS PERFORMANCE BREAKDOWN")
        lbl_pc_title.setStyleSheet("font-size: 9px; font-weight: bold; color: #38bdf8; font-family: monospace;")
        v_class.addWidget(lbl_pc_title)

        self.table_per_class = QTableWidget()
        self.table_per_class.setColumnCount(5)
        self.table_per_class.setHorizontalHeaderLabels(["Class Label", "Precision", "Recall", "F1-Score", "Support"])
        pch = self.table_per_class.horizontalHeader()
        pch.setFixedHeight(20)
        pch.setStyleSheet("QHeaderView { border: 0; padding: 0; margin: 0; font-size: 8px; }")
        pch.setSectionResizeMode(QHeaderView.Stretch)
        self.table_per_class.verticalHeader().setVisible(False)
        self.table_per_class.setAlternatingRowColors(True)
        self.table_per_class.setMinimumHeight(240)
        self.table_per_class.setStyleSheet(f"QTableWidget {{ background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; font-size: 8px; font-family: monospace; }}")
        v_class.addWidget(self.table_per_class)
        eval_split_row.addLayout(v_class, stretch=1)

        # Right Column: Expanded Confusion Matrix Canvas
        v_cm = QVBoxLayout()
        v_cm.setSpacing(4)
        cm_head = QHBoxLayout()
        lbl_cm_title = QLabel("CONFUSION MATRIX")
        lbl_cm_title.setStyleSheet(f"font-size: 9px; font-weight: bold; color: {MATERIALS.accent}; font-family: monospace;")
        cm_head.addWidget(lbl_cm_title)
        cm_head.addStretch(1)

        self.btn_toggle_cm_size = QPushButton("⤢ Extra Large")
        self.btn_toggle_cm_size.setStyleSheet(f"padding: 1px 6px; font-size: 8px; font-family: monospace; background: {MATERIALS.subsurface}; color: {MATERIALS.accent}; border: 1px solid {MATERIALS.edge_border}; border-radius: 3px;")
        self.btn_toggle_cm_size.setCheckable(True)
        self.btn_toggle_cm_size.toggled.connect(self._on_toggle_cm_size)
        cm_head.addWidget(self.btn_toggle_cm_size)
        v_cm.addLayout(cm_head)

        self.cm_widget = ConfusionMatrixWidget()
        self.cm_widget.setMinimumHeight(260)
        v_cm.addWidget(self.cm_widget)
        eval_split_row.addLayout(v_cm, stretch=1)

        sc_layout.addLayout(eval_split_row)

        # BOTTOM: Feature Importance Summary
        lbl_fi_title = QLabel("TOP PREDICTIVE FEATURES (Model Weight Importance)")
        lbl_fi_title.setStyleSheet("font-size: 9px; font-weight: bold; color: #94a3b8; font-family: monospace; margin-top: 2px;")
        sc_layout.addWidget(lbl_fi_title)

        self.lbl_feature_ranks = QLabel("Select a trained model to inspect feature attribution weights.")
        self.lbl_feature_ranks.setStyleSheet(f"color: {MATERIALS.text_secondary}; font-family: monospace; font-size: 8px; background: {MATERIALS.canvas}; padding: 5px 8px; border-radius: 4px; border: 1px solid {MATERIALS.edge_border};")
        sc_layout.addWidget(self.lbl_feature_ranks)

        self.right_scroll.setWidget(scroll_content)
        right_layout.addWidget(self.right_scroll)
        self.splitter.addWidget(right_box)

        # Proportion: 28% Registry / 72% Evaluation
        self.splitter.setStretchFactor(0, 28)
        self.splitter.setStretchFactor(1, 72)
        self.splitter.setSizes([380, 1020])

        main_layout.addWidget(self.splitter, 1)

    def _create_metric_pill(self, label: str, val: str, color: str) -> QLabel:
        lbl = QLabel(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>{label}</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: {color}; font-family: monospace;'>{val}</span>"
            f"</div>"
        )
        lbl.setAlignment(Qt.AlignCenter)
        lbl.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 4px 6px;")
        return lbl

    def update_theme(self):
        self.lbl_train_badge.setStyleSheet(
            f"color: {MATERIALS.hypothesis_supported}; background: {MATERIALS.hypothesis_supported_bg}; "
            f"border: 1px solid {MATERIALS.hypothesis_supported_border}; "
            "padding: 2px 7px; border-radius: 3px; font-size: 9px; font-family: monospace; font-weight: bold;"
        )
        self.lbl_target_col.setStyleSheet(
            f"color: {MATERIALS.accent}; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; padding: 2px 6px; border-radius: 3px; font-size: 9px; font-family: monospace; font-weight: bold;"
        )
        self.splitter.setStyleSheet(f"QSplitter::handle {{ background: {MATERIALS.edge_border}; }} QSplitter::handle:hover {{ background: {MATERIALS.accent}; }}")
        self.table_models.setStyleSheet(
            f"QTableWidget {{ background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; font-size: 9px; font-family: monospace; }} "
            f"QTableWidget::item:selected {{ background: {MATERIALS.glass_active}; color: {MATERIALS.accent}; }}"
        )
        self.frame_header.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 6px 8px;")
        self.lbl_eval_model_title.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 10px; font-weight: bold; font-family: monospace;")
        self.lbl_eval_lineage.setStyleSheet(f"color: {MATERIALS.text_muted}; font-size: 9px; font-family: monospace;")
        self.lbl_eval_dataset_info.setStyleSheet(f"color: {MATERIALS.text_secondary}; font-size: 9px; font-family: monospace;")
        self.banner_training.setStyleSheet(f"color: {MATERIALS.accent}; background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.accent}; border-radius: 3px; padding: 5px 8px; font-size: 9px; font-family: monospace; font-weight: bold;")
        self.table_per_class.setStyleSheet(f"QTableWidget {{ background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; font-size: 8px; font-family: monospace; }}")
        self.btn_toggle_cm_size.setStyleSheet(f"padding: 1px 6px; font-size: 8px; font-family: monospace; background: {MATERIALS.subsurface}; color: {MATERIALS.accent}; border: 1px solid {MATERIALS.edge_border}; border-radius: 3px;")
        self.lbl_feature_ranks.setStyleSheet(f"color: {MATERIALS.text_secondary}; font-family: monospace; font-size: 8px; background: {MATERIALS.canvas}; padding: 5px 8px; border-radius: 4px; border: 1px solid {MATERIALS.edge_border};")
        for pill in (self.lbl_acc, self.lbl_roc, self.lbl_f1, self.lbl_prec, self.lbl_rec, self.lbl_fpr):
            pill.setStyleSheet(f"background: {MATERIALS.canvas}; border: 1px solid {MATERIALS.edge_border}; border-radius: 4px; padding: 4px 6px;")
        if hasattr(self, "cm_widget"):
            self.cm_widget.update()

    def _on_algorithm_changed(self, algo: str):
        if algo in ("logistic_regression", "neural_mlp"):
            self.widget_rf.setVisible(False)
            self.widget_lr.setVisible(True)
        else:
            self.widget_rf.setVisible(True)
            self.widget_lr.setVisible(False)

    def _on_toggle_cm_size(self, checked: bool):
        self.cm_widget.set_enlarged(checked)
        self.btn_toggle_cm_size.setText("⤢ Standard Size" if checked else "⤢ Extra Large")

    def _clear_evaluation_panel(self, message: str = "Select a trained model from the registry to inspect held-out evaluation."):
        self.lbl_eval_model_title.setText("Evaluated Model: None Selected")
        self.lbl_eval_lineage.setText("Run ID: — · Evaluation ID: — · Created: —")
        self.lbl_eval_dataset_info.setText(message)
        self.lbl_eval_warning.setVisible(False)
        for label, pill in [("Accuracy", self.lbl_acc), ("ROC-AUC", self.lbl_roc), ("F1-Macro", self.lbl_f1),
                            ("Precision", self.lbl_prec), ("Recall", self.lbl_rec), ("FPR", self.lbl_fpr)]:
            pill.setText(
                f"<div style='text-align: center;'>"
                f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>{label}</span><br/>"
                f"<span style='font-size: 15px; font-weight: bold; color: #64748b; font-family: monospace;'>—</span>"
                f"</div>"
            )
        self.table_per_class.setRowCount(0)
        self.cm_widget.set_matrix([], [])
        self.lbl_feature_ranks.setText("Select a trained model to inspect feature attribution weights.")

    def _on_dataset_selection_changed(self):
        ds_id = self.combo_dataset.currentData()
        if not ds_id:
            self.lbl_dataset_status.setText("Selected Dataset: None · Records: 0 · Target: —")
            self.lbl_target_col.setText("—")
            self._clear_evaluation_panel()
            return
        ds = DatasetService.get_dataset(ds_id)
        if ds:
            row_cnt = f"{ds.row_count:,}" if ds.row_count is not None else "0"
            tgt = ds.target_column or "attack_cat"
            self.lbl_target_col.setText(tgt)
            self.lbl_dataset_status.setText(f"Selected: {ds.name} · Records: {row_cnt} · Target Column: {tgt}")

            # Auto-select the most recent trained model for this dataset (by ID or matching name)
            matched_row = None
            for r_idx in range(self.table_models.rowCount()):
                it = self.table_models.item(r_idx, 0)
                if not it:
                    continue
                m_id = it.data(Qt.UserRole)
                m_ds_id = it.data(Qt.UserRole + 1)
                m_ds_name = it.data(Qt.UserRole + 2)
                if m_ds_id == ds_id or (m_ds_name and m_ds_name == ds.name):
                    matched_row = r_idx
                    break

            if matched_row is not None:
                self.table_models.selectRow(matched_row)
                self._on_model_selected()
            else:
                self.table_models.clearSelection()
                self._clear_evaluation_panel(
                    f"Dataset '{ds.name}' selected ({row_cnt} flows). Click 'Train Detection Model' to start leak-free training."
                )

    def refresh_models(self):
        import os
        models = ModelService.list_models()
        trained_ds_ids = {m.dataset_id for m in models if m.dataset_id}
        datasets = DatasetService.list_datasets()
        # Sort so datasets that already have trained models are preferred during deduplication
        datasets_sorted = sorted(datasets, key=lambda d: (0 if d.id in trained_ds_ids else 1))
        seen_ds = set()
        unique_datasets = []
        for d in datasets_sorted:
            key = (d.name, d.row_count or 0)
            if key not in seen_ds and d.file_path and os.path.exists(d.file_path):
                seen_ds.add(key)
                unique_datasets.append(d)
        if not unique_datasets:
            unique_datasets = datasets[:20]

        self.combo_dataset.blockSignals(True)
        self.combo_dataset.clear()
        for d in unique_datasets:
            self.combo_dataset.addItem(f"{d.name} ({d.row_count or 0:,} rows)", d.id)
        self.combo_dataset.blockSignals(False)

        self.table_models.setRowCount(len(models))

        for row, m in enumerate(models):
            eval_obj = m.evaluations[0] if getattr(m, "evaluations", None) else None
            f1_str = f"{eval_obj.f1_macro * 100:.1f}%" if eval_obj and eval_obj.f1_macro is not None else "—"
            ds_name = m.dataset.name if getattr(m, "dataset", None) else "Custom"

            item_run_id = QTableWidgetItem(f"MOD-{m.id[:8].upper()}")
            item_run_id.setData(Qt.UserRole, m.id)
            item_run_id.setData(Qt.UserRole + 1, m.dataset_id)
            item_run_id.setData(Qt.UserRole + 2, ds_name)
            item_run_id.setToolTip(f"Full Model Run UUID: {m.id}\nTarget: {m.target_column}\nDataset ID: {m.dataset_id}")
            item_run_id.setForeground(QColor("#38bdf8"))
            item_run_id.setFont(QFont("Menlo", 8, QFont.Bold))

            item_name = QTableWidgetItem(m.name)
            item_name.setData(Qt.UserRole, m.id)
            item_name.setToolTip(f"{m.name} (Algorithm: {m.algorithm})")

            item_algo = QTableWidgetItem(m.algorithm)
            item_algo.setData(Qt.UserRole, m.id)

            ds_name = m.dataset.name if getattr(m, "dataset", None) else "Custom"
            item_ds = QTableWidgetItem(ds_name)
            item_ds.setData(Qt.UserRole, m.id)
            item_ds.setToolTip(f"Training Dataset: {ds_name} (ID: {m.dataset_id})")
            item_ds.setForeground(QColor("#94a3b8"))

            item_status = QTableWidgetItem(m.status.upper())
            item_status.setData(Qt.UserRole, m.id)
            item_status.setForeground(QColor("#10b981" if m.status == "ready" else "#ef4444"))

            created_str = str(m.created_at)[:19] if m.created_at else "-"
            item_date = QTableWidgetItem(created_str)
            item_date.setData(Qt.UserRole, m.id)

            self.table_models.setItem(row, 0, item_run_id)
            self.table_models.setItem(row, 1, item_name)
            self.table_models.setItem(row, 2, item_algo)
            self.table_models.setItem(row, 3, item_ds)
            self.table_models.setItem(row, 4, item_status)
            self.table_models.setItem(row, 5, item_date)

        # Trigger dataset selection update
        self._on_dataset_selection_changed()

        # If a model exists for the selected dataset, select it
        ds_id = self.combo_dataset.currentData()
        selected_row = None
        for r_idx, m in enumerate(models):
            if m.dataset_id == ds_id:
                selected_row = r_idx
                break
        if selected_row is not None:
            self.table_models.selectRow(selected_row)
        elif models:
            self.table_models.selectRow(0)

    def _on_model_selected(self):
        items = self.table_models.selectedItems()
        if not items:
            return
        model_id = items[0].data(Qt.UserRole)
        model = ModelService.get_model(model_id)
        if not model or not model.evaluations:
            self._clear_evaluation_panel(f"No evaluation records found for model {model_id}.")
            return

        eval_obj = model.evaluations[0]
        report_dict = {}
        try:
            report_dict = json.loads(eval_obj.classification_report_json or "{}")
        except Exception:
            pass

        meta = report_dict.get("_metadata", {})
        test_samples = meta.get("test_samples_count", eval_obj.test_samples_count)
        roc_val = meta.get("roc_auc")
        warning_msg = meta.get("small_sample_warning")
        is_synth = meta.get("is_synthetic", False)
        ds_type = meta.get("dataset_type", "unknown")
        total_rows = meta.get("total_dataset_rows", 0)

        ds_name = model.dataset.name if getattr(model, "dataset", None) else "Custom"
        eval_id_disp = f"EVAL-{eval_obj.id[:8].upper()}" if getattr(eval_obj, "id", None) else "EVAL-—"
        run_id_disp = f"MOD-{model.id[:8].upper()}"
        created_disp = str(model.created_at)[:19] if model.created_at else "Unknown"

        # 1. Update Structured Header Hierarchy
        self.lbl_eval_model_title.setText(f"Evaluated Model: {model.name}  ·  Algorithm: {model.algorithm}")
        self.lbl_eval_lineage.setText(
            f"Run ID: {run_id_disp} ({model.id})  ·  Evaluation ID: {eval_id_disp}  ·  Trained: {created_disp} UTC"
        )
        self.lbl_eval_dataset_info.setText(
            f"Dataset: {ds_name} (ID: {model.dataset_id})  ·  Held-Out Test Split: {test_samples:,} flows  ·  Total Dataset: {total_rows:,} flows"
        )

        # Provenance / Benchmark Banners
        if is_synth:
            self.lbl_eval_warning.setStyleSheet(f"color: {MATERIALS.hypothesis_unresolved}; background: {MATERIALS.hypothesis_unresolved_bg}; border: 1px solid {MATERIALS.hypothesis_unresolved_border}; border-radius: 3px; padding: 4px 6px; font-size: 9px; font-family: monospace;")
            self.lbl_eval_warning.setText(
                f"⚠️ SYNTHETIC BENCHMARK: Evaluated on synthetic demonstration data ({total_rows:,} rows). "
                f"Metrics reflect offline sample verification, not real-world intrusion detection generalization."
            )
            self.lbl_eval_warning.setVisible(True)
        elif "unsw" in ds_name.lower():
            self.lbl_eval_warning.setStyleSheet(f"color: {MATERIALS.hypothesis_supported}; background: {MATERIALS.hypothesis_supported_bg}; border: 1px solid {MATERIALS.hypothesis_supported_border}; border-radius: 3px; padding: 4px 6px; font-size: 9px; font-family: monospace;")
            self.lbl_eval_warning.setText(
                f"🛡️ GENUINE RESEARCH DATASET: Australian Centre for Cyber Security (ACCS) UNSW-NB15 Benchmark. "
                f"Held-out test split: {test_samples:,} flows (zero leakage; preprocessing fitted strictly on train split)."
            )
            self.lbl_eval_warning.setVisible(True)
        elif ds_type == "cicids2017" or "cicids" in ds_name.lower():
            self.lbl_eval_warning.setStyleSheet(f"color: {MATERIALS.hypothesis_supported}; background: {MATERIALS.hypothesis_supported_bg}; border: 1px solid {MATERIALS.hypothesis_supported_border}; border-radius: 3px; padding: 4px 6px; font-size: 9px; font-family: monospace;")
            self.lbl_eval_warning.setText(
                f"🛡️ GENUINE RESEARCH DATASET: Canadian Institute for Cybersecurity (UNB) CICIDS2017 benchmark. "
                f"Held-out test split: {test_samples:,} flows (zero leakage; preprocessing fitted strictly on train split)."
            )
            self.lbl_eval_warning.setVisible(True)
        elif warning_msg:
            self.lbl_eval_warning.setStyleSheet(f"color: {MATERIALS.hypothesis_unresolved}; background: {MATERIALS.hypothesis_unresolved_bg}; border: 1px solid {MATERIALS.hypothesis_unresolved_border}; border-radius: 3px; padding: 4px 6px; font-size: 9px; font-family: monospace;")
            self.lbl_eval_warning.setText(f"⚠️ BENCHMARK WARNING: {warning_msg}")
            self.lbl_eval_warning.setVisible(True)
        else:
            self.lbl_eval_warning.setVisible(False)

        # 2. Update Metric KPI Strip
        self.lbl_acc.setText(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>Accuracy</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: #10b981; font-family: monospace;'>{eval_obj.accuracy * 100:.1f}%</span>"
            f"</div>"
        )
        roc_display = f"{roc_val * 100:.1f}%" if roc_val is not None else "—"
        self.lbl_roc.setText(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>ROC-AUC</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: #06b6d4; font-family: monospace;'>{roc_display}</span>"
            f"</div>"
        )
        self.lbl_f1.setText(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>F1-Macro</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: #22d3ee; font-family: monospace;'>{eval_obj.f1_macro * 100:.1f}%</span>"
            f"</div>"
        )
        self.lbl_prec.setText(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>Precision</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: #f59e0b; font-family: monospace;'>{eval_obj.precision_macro * 100:.1f}%</span>"
            f"</div>"
        )
        self.lbl_rec.setText(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>Recall</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: #a855f7; font-family: monospace;'>{eval_obj.recall_macro * 100:.1f}%</span>"
            f"</div>"
        )
        self.lbl_fpr.setText(
            f"<div style='text-align: center;'>"
            f"<span style='color: #8492a6; font-size: 9px; font-weight: 600; text-transform: uppercase;'>FPR</span><br/>"
            f"<span style='font-size: 15px; font-weight: bold; color: #ef4444; font-family: monospace;'>{eval_obj.false_positive_rate * 100:.2f}%</span>"
            f"</div>"
        )

        # 3. Populate Per-Class Breakdown Table
        classes = json.loads(model.target_classes_json or "[]")
        class_rows = []
        for cls_name in classes:
            c_info = report_dict.get(cls_name, {})
            p_val = f"{c_info.get('precision', 0.0) * 100:.1f}%"
            r_val = f"{c_info.get('recall', 0.0) * 100:.1f}%"
            f_val = f"{c_info.get('f1-score', 0.0) * 100:.1f}%"
            s_val = str(int(c_info.get('support', 0)))
            class_rows.append((cls_name, p_val, r_val, f_val, s_val))

        self.table_per_class.setRowCount(len(class_rows))
        for r_i, c_vals in enumerate(class_rows):
            for c_i, v in enumerate(c_vals):
                it = QTableWidgetItem(v)
                it.setFlags(Qt.ItemIsEnabled | Qt.ItemIsSelectable)
                if c_i == 0:
                    it.setForeground(QColor("#22d3ee"))
                elif c_i == 4:
                    it.setForeground(QColor("#cbd5e1"))
                self.table_per_class.setItem(r_i, c_i, it)

        # 4. Confusion Matrix
        cm = json.loads(eval_obj.confusion_matrix_json or "[]")
        self.cm_widget.set_matrix(cm, classes)

        # 5. Feature Importances
        imps = ModelService.get_feature_importances(model.id)
        if imps:
            lines = [f"{i+1}. {item['feature']}: {item['importance']:.4f} ({item['importance']*100:.1f}%)" for i, item in enumerate(imps[:6])]
            self.lbl_feature_ranks.setText("\n".join(lines))
        else:
            self.lbl_feature_ranks.setText("Feature weights computed via standard supervised pipeline.")

    def _on_start_training(self):
        dataset_id = self.combo_dataset.currentData()
        if not dataset_id:
            QMessageBox.warning(self, "Dataset Required", "Please select or import a dataset first.")
            return

        ds = DatasetService.get_dataset(dataset_id)
        if not ds:
            QMessageBox.warning(self, "Dataset Missing", "Selected dataset record not found.")
            return

        algo = self.combo_algo.currentText()
        split = self.spin_split.value()

        # Gather contextual parameters
        train_kwargs: Dict[str, Any] = {
            "dataset_id": dataset_id,
            "algorithm": algo,
            "test_size": split,
        }

        if algo == "neural_mlp":
            max_i = self.spin_max_iter.value()
            train_kwargs["name"] = "Neural MLP IDS (128-64-32)"
            train_kwargs["max_iter"] = max(120, max_i)
        elif algo == "logistic_regression":
            reg_c = self.spin_reg_c.value()
            max_i = self.spin_max_iter.value()
            train_kwargs["name"] = f"Logistic Regression IDS (C={reg_c})"
            train_kwargs["c_param"] = reg_c
            train_kwargs["max_iter"] = max_i
        else:
            trees = self.spin_trees.value()
            depth = self.spin_depth.value()
            train_kwargs["name"] = f"Random Forest IDS ({trees} Trees)"
            train_kwargs["n_estimators"] = trees
            train_kwargs["max_depth"] = depth

        self._is_training = True
        self.btn_train.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.banner_training.setVisible(True)
        self.job_status_changed.emit(f"TRAINING {algo.upper()}")
        self.lbl_train_status.setText(f"⏳ Training {algo} model on '{ds.name}' in background thread... (leakage-free stratified split)")

        worker = AsyncWorker(ModelService.train_model, **train_kwargs)
        worker.signals.finished.connect(self._on_training_finished)
        worker.signals.error.connect(self._on_training_error)
        self.threadpool.start(worker)

    def _on_training_finished(self, result):
        self._is_training = False
        self.btn_train.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.banner_training.setVisible(False)
        self.job_status_changed.emit(None)

        model_ver, eval_obj = result
        self.lbl_train_status.setText(f"● Training complete! Model '{model_ver.name}' evaluated on held-out test split.")

        # Refresh registry and select the newly trained model
        self.refresh_models()
        self.table_models.selectRow(0)

        QMessageBox.information(
            self,
            "Model Trained Successfully",
            f"Model: {model_ver.name}\n"
            f"Dataset: {model_ver.dataset.name if model_ver.dataset else 'Dataset'}\n"
            f"Test Samples: {eval_obj.test_samples_count}\n"
            f"Accuracy: {eval_obj.accuracy*100:.1f}%\n"
            f"F1-Macro: {eval_obj.f1_macro*100:.1f}%\n"
            f"Leakage Protection: Active (Preprocessing fitted strictly on X_train)"
        )

    def _on_training_error(self, err_msg):
        self._is_training = False
        self.btn_train.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.banner_training.setVisible(False)
        self.job_status_changed.emit(None)
        self.lbl_train_status.setText(f"✕ Training failed: {err_msg}")
        QMessageBox.critical(self, "Training Error", err_msg)
