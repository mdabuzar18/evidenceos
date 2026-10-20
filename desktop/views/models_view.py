import json
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QComboBox, QSpinBox, QDoubleSpinBox, QMessageBox, QProgressBar, QSplitter,
    QScrollArea, QFrame
)
from PySide6.QtCore import Qt, QThreadPool
from PySide6.QtGui import QColor

from desktop.services.model_service import ModelService
from desktop.services.dataset_service import DatasetService
from desktop.widgets.chart_widgets import ConfusionMatrixWidget
from desktop.workers import AsyncWorker


class ModelsView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.threadpool = QThreadPool.globalInstance()
        self._init_ui()
        self.refresh_models()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # 1. Training Configuration Card
        train_box = QGroupBox("Supervised ML Detection Pipeline & Leak-Free Training")
        train_layout = QVBoxLayout(train_box)
        train_layout.setContentsMargins(12, 10, 12, 10)
        train_layout.setSpacing(8)

        cfg_row = QHBoxLayout()
        cfg_row.addWidget(QLabel("Dataset:"))
        self.combo_dataset = QComboBox()
        self.combo_dataset.setMinimumWidth(220)
        cfg_row.addWidget(self.combo_dataset)

        cfg_row.addWidget(QLabel("Algorithm:"))
        self.combo_algo = QComboBox()
        self.combo_algo.addItems(["random_forest", "logistic_regression"])
        cfg_row.addWidget(self.combo_algo)

        cfg_row.addWidget(QLabel("Trees:"))
        self.spin_trees = QSpinBox()
        self.spin_trees.setRange(10, 500)
        self.spin_trees.setValue(100)
        cfg_row.addWidget(self.spin_trees)

        cfg_row.addWidget(QLabel("Test Split:"))
        self.spin_split = QDoubleSpinBox()
        self.spin_split.setRange(0.1, 0.4)
        self.spin_split.setSingleStep(0.05)
        self.spin_split.setValue(0.20)
        cfg_row.addWidget(self.spin_split)

        self.btn_train = QPushButton("Train Detection Model")
        self.btn_train.setObjectName("actionButton")
        self.btn_train.clicked.connect(self._on_start_training)
        cfg_row.addWidget(self.btn_train)

        train_layout.addLayout(cfg_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 0)
        self.progress_bar.setVisible(False)
        self.progress_bar.setFixedHeight(5)
        train_layout.addWidget(self.progress_bar)

        self.lbl_train_status = QLabel("Leak-free training pipeline: train/test split occurs before fitting imputer, scaler, and encoders.")
        self.lbl_train_status.setStyleSheet("color: #94a3b8; font-size: 11px;")
        train_layout.addWidget(self.lbl_train_status)

        main_layout.addWidget(train_box)

        # 2. Main Splitter: Left = Models List; Right = Detailed Evaluation
        splitter = QSplitter(Qt.Horizontal)

        # Left: Model Version History
        left_box = QGroupBox("Trained Model Registry")
        left_layout = QVBoxLayout(left_box)
        left_layout.setContentsMargins(10, 10, 10, 10)

        self.table_models = QTableWidget()
        self.table_models.setColumnCount(5)
        self.table_models.setHorizontalHeaderLabels(["Model Name", "Algorithm", "Target", "Status", "Created At"])
        h = self.table_models.horizontalHeader()
        h.setSectionResizeMode(QHeaderView.Interactive)
        h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table_models.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_models.setSelectionMode(QTableWidget.SingleSelection)
        self.table_models.itemSelectionChanged.connect(self._on_model_selected)
        left_layout.addWidget(self.table_models)
        splitter.addWidget(left_box)

        # Right: Detailed Evaluation in a Scroll Area
        right_box = QGroupBox("Held-Out Evaluation Metrics & Class Breakdown")
        right_layout = QVBoxLayout(right_box)
        right_layout.setContentsMargins(8, 8, 8, 8)

        right_scroll = QScrollArea()
        right_scroll.setWidgetResizable(True)
        right_scroll.setStyleSheet("border: none; background: transparent;")

        scroll_content = QWidget()
        sc_layout = QVBoxLayout(scroll_content)
        sc_layout.setContentsMargins(6, 4, 6, 6)
        sc_layout.setSpacing(10)

        # Header note & Small Sample Warning Banner
        self.lbl_eval_info = QLabel("Evaluation Dataset: Held-out test split (Zero Data Leakage)")
        self.lbl_eval_info.setStyleSheet("color: #cbd5e1; font-size: 11px; font-weight: bold;")
        sc_layout.addWidget(self.lbl_eval_info)

        self.lbl_warning = QLabel("")
        self.lbl_warning.setWordWrap(True)
        self.lbl_warning.setStyleSheet("color: #f59e0b; background: #1c1508; border: 1px solid #78350f; border-radius: 4px; padding: 6px; font-size: 10px; font-family: monospace;")
        self.lbl_warning.setVisible(False)
        sc_layout.addWidget(self.lbl_warning)

        # Metrics KPI strip (6 cards)
        metrics_row = QHBoxLayout()
        metrics_row.setSpacing(6)
        self.lbl_acc = self._create_metric_pill("Accuracy", "-", "#10b981")
        self.lbl_roc = self._create_metric_pill("ROC-AUC", "-", "#06b6d4")
        self.lbl_f1 = self._create_metric_pill("F1-Macro", "-", "#22d3ee")
        self.lbl_prec = self._create_metric_pill("Precision", "-", "#f59e0b")
        self.lbl_rec = self._create_metric_pill("Recall", "-", "#a855f7")
        self.lbl_fpr = self._create_metric_pill("FPR", "-", "#ef4444")

        for p in [self.lbl_acc, self.lbl_roc, self.lbl_f1, self.lbl_prec, self.lbl_rec, self.lbl_fpr]:
            metrics_row.addWidget(p)
        sc_layout.addLayout(metrics_row)

        # Per-Class Performance Table
        lbl_pc_title = QLabel("PER-CLASS EVALUATION BREAKDOWN (Held-Out Test Set)")
        lbl_pc_title.setStyleSheet("font-size: 10px; font-weight: bold; color: #64748b; font-family: monospace; margin-top: 6px;")
        sc_layout.addWidget(lbl_pc_title)

        self.table_per_class = QTableWidget()
        self.table_per_class.setColumnCount(5)
        self.table_per_class.setHorizontalHeaderLabels(["Class Label", "Precision", "Recall", "F1-Score", "Test Support"])
        self.table_per_class.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table_per_class.verticalHeader().setVisible(False)
        self.table_per_class.setAlternatingRowColors(True)
        self.table_per_class.setFixedHeight(95)
        sc_layout.addWidget(self.table_per_class)

        # Confusion Matrix
        lbl_cm_title = QLabel("CONFUSION MATRIX (Actual Rows vs. Predicted Columns)")
        lbl_cm_title.setStyleSheet("font-size: 10px; font-weight: bold; color: #64748b; font-family: monospace; margin-top: 6px;")
        sc_layout.addWidget(lbl_cm_title)

        self.cm_widget = ConfusionMatrixWidget()
        sc_layout.addWidget(self.cm_widget)

        # Feature Importance summary
        lbl_fi_title = QLabel("TOP PREDICTIVE FEATURES (Model Weight Importance)")
        lbl_fi_title.setStyleSheet("font-size: 10px; font-weight: bold; color: #64748b; font-family: monospace; margin-top: 6px;")
        sc_layout.addWidget(lbl_fi_title)

        self.lbl_feature_ranks = QLabel("Select a trained model to inspect feature attribution weights.")
        self.lbl_feature_ranks.setStyleSheet("color: #cbd5e1; font-family: monospace; font-size: 11px; background: #090e1a; padding: 8px; border-radius: 4px; border: 1px solid #1e293b;")
        sc_layout.addWidget(self.lbl_feature_ranks)

        right_scroll.setWidget(scroll_content)
        right_layout.addWidget(right_scroll)
        splitter.addWidget(right_box)

        splitter.setStretchFactor(0, 2)
        splitter.setStretchFactor(1, 3)

        main_layout.addWidget(splitter)

    def _create_metric_pill(self, label: str, val: str, color: str) -> QLabel:
        lbl = QLabel(f"<b>{label}</b><br/><span style='font-size: 15px; color: {color}; font-family: monospace;'>{val}</span>")
        lbl.setAlignment(Qt.AlignCenter)
        lbl.setStyleSheet("background: #090e1a; border: 1px solid #1e293b; border-radius: 4px; padding: 5px;")
        return lbl

    def refresh_models(self):
        datasets = DatasetService.list_datasets()
        self.combo_dataset.clear()
        for d in datasets:
            self.combo_dataset.addItem(f"{d.name} ({d.row_count or 0} rows)", d.id)

        models = ModelService.list_models()
        self.table_models.setRowCount(len(models))

        for row, m in enumerate(models):
            item_name = QTableWidgetItem(m.name)
            item_name.setData(Qt.UserRole, m.id)
            item_name.setForeground(QColor("#22d3ee"))

            item_algo = QTableWidgetItem(m.algorithm)
            item_target = QTableWidgetItem(m.target_column)
            item_status = QTableWidgetItem(m.status.upper())
            item_status.setForeground(QColor("#10b981" if m.status == "ready" else "#ef4444"))

            created_str = str(m.created_at)[:19] if m.created_at else "-"
            item_date = QTableWidgetItem(created_str)

            self.table_models.setItem(row, 0, item_name)
            self.table_models.setItem(row, 1, item_algo)
            self.table_models.setItem(row, 2, item_target)
            self.table_models.setItem(row, 3, item_status)
            self.table_models.setItem(row, 4, item_date)

        if models:
            self.table_models.selectRow(0)

    def _on_model_selected(self):
        items = self.table_models.selectedItems()
        if not items:
            return
        model_id = items[0].data(Qt.UserRole)
        model = ModelService.get_model(model_id)
        if not model or not model.evaluations:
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

        self.lbl_eval_info.setText(
            f"Evaluated Model: {model.name}  ·  Held-out Test Samples: {test_samples}  ·  Algorithm: {model.algorithm}"
        )

        if warning_msg:
            self.lbl_warning.setText(
                f"⚠️ SMALL BENCHMARK WARNING: {warning_msg}\n"
                f"100% metrics on tiny datasets reflect sample size constraints, not synthetic or overfitted claims."
            )
            self.lbl_warning.setVisible(True)
        elif test_samples < 30:
            self.lbl_warning.setText(
                f"⚠️ SMALL BENCHMARK WARNING: Evaluated on {test_samples} held-out test samples. "
                f"Ingest full benchmark captures for production statistical significance."
            )
            self.lbl_warning.setVisible(True)
        else:
            self.lbl_warning.setVisible(False)

        # Update Metric Pills
        self.lbl_acc.setText(f"<b>Accuracy</b><br/><span style='font-size: 15px; color: #10b981; font-family: monospace;'>{eval_obj.accuracy * 100:.1f}%</span>")
        roc_display = f"{roc_val * 100:.1f}%" if roc_val is not None else "N/A"
        self.lbl_roc.setText(f"<b>ROC-AUC</b><br/><span style='font-size: 15px; color: #06b6d4; font-family: monospace;'>{roc_display}</span>")
        self.lbl_f1.setText(f"<b>F1-Macro</b><br/><span style='font-size: 15px; color: #22d3ee; font-family: monospace;'>{eval_obj.f1_macro * 100:.1f}%</span>")
        self.lbl_prec.setText(f"<b>Precision</b><br/><span style='font-size: 15px; color: #f59e0b; font-family: monospace;'>{eval_obj.precision_macro * 100:.1f}%</span>")
        self.lbl_rec.setText(f"<b>Recall</b><br/><span style='font-size: 15px; color: #a855f7; font-family: monospace;'>{eval_obj.recall_macro * 100:.1f}%</span>")
        self.lbl_fpr.setText(f"<b>FPR</b><br/><span style='font-size: 15px; color: #ef4444; font-family: monospace;'>{eval_obj.false_positive_rate * 100:.2f}%</span>")

        # Populate Per-Class Breakdown Table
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

        # Confusion Matrix
        cm = json.loads(eval_obj.confusion_matrix_json or "[]")
        self.cm_widget.set_matrix(cm, classes)

        # Feature importances
        imps = ModelService.get_feature_importances(model.id)
        if imps:
            lines = [f"{i+1}. {item['feature']}: {item['importance']:.4f} ({item['importance']*100:.1f}%)" for i, item in enumerate(imps[:5])]
            self.lbl_feature_ranks.setText("\n".join(lines))
        else:
            self.lbl_feature_ranks.setText("Feature weights computed via standard pipeline.")

    def _on_start_training(self):
        dataset_id = self.combo_dataset.currentData()
        if not dataset_id:
            QMessageBox.warning(self, "Dataset Required", "Please select or import a dataset first.")
            return

        algo = self.combo_algo.currentText()
        trees = self.spin_trees.value()
        split = self.spin_split.value()

        self.btn_train.setEnabled(False)
        self.progress_bar.setVisible(True)
        self.lbl_train_status.setText(f"Training {algo} model in background thread... (leakage-free stratified split)")

        worker = AsyncWorker(
            ModelService.train_model,
            dataset_id=dataset_id,
            name=f"Random Forest IDS ({trees} Trees)" if algo == "random_forest" else "Logistic Regression IDS",
            algorithm=algo,
            n_estimators=trees,
            test_size=split
        )
        worker.signals.finished.connect(self._on_training_finished)
        worker.signals.error.connect(self._on_training_error)
        self.threadpool.start(worker)

    def _on_training_finished(self, result):
        self.btn_train.setEnabled(True)
        self.progress_bar.setVisible(False)
        model_ver, eval_obj = result
        self.lbl_train_status.setText(f"Training complete! Model '{model_ver.name}' evaluated on held-out test split.")
        self.refresh_models()
        QMessageBox.information(
            self,
            "Model Trained Successfully",
            f"Model: {model_ver.name}\n"
            f"Test Samples: {eval_obj.test_samples_count}\n"
            f"Accuracy: {eval_obj.accuracy*100:.1f}%\n"
            f"F1-Macro: {eval_obj.f1_macro*100:.1f}%\n"
            f"Leakage Protection: Active (Preprocessing fitted strictly on X_train)"
        )

    def _on_training_error(self, err_msg):
        self.btn_train.setEnabled(True)
        self.progress_bar.setVisible(False)
        self.lbl_train_status.setText(f"Training failed: {err_msg}")
        QMessageBox.critical(self, "Training Error", err_msg)
