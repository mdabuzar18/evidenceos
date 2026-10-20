import os
import json
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QFileDialog, QMessageBox, QComboBox, QSplitter
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor
from desktop.services.dataset_service import DatasetService


class DatasetsView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_dataset_id = None
        self._init_ui()
        self.refresh_datasets()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # Header Bar & Actions
        header_box = QGroupBox("Dataset Repository & Ingestion Telemetry")
        h_layout = QHBoxLayout(header_box)

        lbl_desc = QLabel("Ingest real or synthetic intrusion detection benchmark captures (.csv). Inspect schemas, select classification targets, and validate distributions.")
        lbl_desc.setStyleSheet("color: #94a3b8; font-size: 11px;")
        h_layout.addWidget(lbl_desc, stretch=1)

        btn_upload = QPushButton("Import Local CSV Dataset")
        btn_upload.setObjectName("actionButton")
        btn_upload.clicked.connect(self._on_import_csv)
        h_layout.addWidget(btn_upload)

        btn_sample1 = QPushButton("Load CICIDS2017 Sample")
        btn_sample1.clicked.connect(lambda: self._on_load_sample("cicids2017"))
        h_layout.addWidget(btn_sample1)

        btn_sample2 = QPushButton("Load UNSW-NB15 Sample")
        btn_sample2.clicked.connect(lambda: self._on_load_sample("unsw_nb15"))
        h_layout.addWidget(btn_sample2)

        main_layout.addWidget(header_box)

        # Splitter: Top = Dataset Inventory; Bottom = Preview & Schema
        splitter = QSplitter(Qt.Vertical)

        # Top Box: Datasets Table
        top_box = QGroupBox("Ingested Datasets")
        top_layout = QVBoxLayout(top_box)

        self.table_datasets = QTableWidget()
        self.table_datasets.setColumnCount(7)
        self.table_datasets.setHorizontalHeaderLabels([
            "Dataset Name", "Filename", "Rows", "Cols", "Target Column", "Created At", "Actions"
        ])
        ds_h = self.table_datasets.horizontalHeader()
        ds_h.setSectionResizeMode(QHeaderView.Interactive)
        ds_h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(1, QHeaderView.Stretch)
        ds_h.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(6, QHeaderView.Fixed)
        self.table_datasets.setColumnWidth(6, 120)
        self.table_datasets.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_datasets.setSelectionMode(QTableWidget.SingleSelection)
        self.table_datasets.itemSelectionChanged.connect(self._on_dataset_selected)
        top_layout.addWidget(self.table_datasets)
        splitter.addWidget(top_box)

        # Bottom Box: Details & Preview Table
        bottom_box = QGroupBox("Dataset Schema & Record Inspector")
        bottom_layout = QVBoxLayout(bottom_box)

        # Target Selector Row
        target_row = QHBoxLayout()
        target_row.addWidget(QLabel("Designated Target Label:"))
        self.combo_target = QComboBox()
        self.combo_target.setMinimumWidth(180)
        target_row.addWidget(self.combo_target)

        btn_set_target = QPushButton("Update Target")
        btn_set_target.clicked.connect(self._on_update_target)
        target_row.addWidget(btn_set_target)

        self.lbl_dist = QLabel("Distribution: -")
        self.lbl_dist.setStyleSheet("color: #22d3ee; font-family: monospace; font-size: 11px;")
        target_row.addWidget(self.lbl_dist, stretch=1)

        bottom_layout.addLayout(target_row)

        self.table_preview = QTableWidget()
        self.table_preview.setAlternatingRowColors(True)
        self.table_preview.horizontalHeader().setDefaultSectionSize(130)
        self.table_preview.horizontalHeader().setSectionResizeMode(QHeaderView.Interactive)
        self.table_preview.setMinimumHeight(180)
        bottom_layout.addWidget(self.table_preview)

        splitter.addWidget(bottom_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 2)

        main_layout.addWidget(splitter)

    def refresh_datasets(self):
        datasets = DatasetService.list_datasets()
        self.table_datasets.setRowCount(len(datasets))

        for row, ds in enumerate(datasets):
            item_name = QTableWidgetItem(ds.name)
            item_name.setData(Qt.UserRole, ds.id)
            item_name.setForeground(QColor("#22d3ee"))

            item_file = QTableWidgetItem(ds.filename)
            item_rows = QTableWidgetItem(f"{ds.row_count:,}" if ds.row_count else "0")
            item_cols = QTableWidgetItem(str(ds.column_count or 0))
            item_target = QTableWidgetItem(ds.target_column or "N/A")
            item_target.setForeground(QColor("#10b981" if ds.target_column else "#f59e0b"))

            created_str = str(ds.created_at)[:19] if ds.created_at else "-"
            item_date = QTableWidgetItem(created_str)

            self.table_datasets.setItem(row, 0, item_name)
            self.table_datasets.setItem(row, 1, item_file)
            self.table_datasets.setItem(row, 2, item_rows)
            self.table_datasets.setItem(row, 3, item_cols)
            self.table_datasets.setItem(row, 4, item_target)
            self.table_datasets.setItem(row, 5, item_date)

            btn_del = QPushButton("Delete")
            btn_del.setStyleSheet("padding: 2px 6px; font-size: 10px; color: #f87171;")
            btn_del.clicked.connect(lambda _, d_id=ds.id: self._on_delete_dataset(d_id))
            self.table_datasets.setCellWidget(row, 6, btn_del)

        if datasets and not self.selected_dataset_id:
            self.table_datasets.selectRow(0)

    def _on_dataset_selected(self):
        selected_rows = self.table_datasets.selectedItems()
        if not selected_rows:
            return
        row = selected_rows[0].row()
        item = self.table_datasets.item(row, 0)
        if not item:
            return
        self.selected_dataset_id = item.data(Qt.UserRole)
        self._load_preview(self.selected_dataset_id)

    def _load_preview(self, dataset_id: str):
        try:
            preview = DatasetService.get_preview_data(dataset_id, limit=50)
            cols = preview.get("columns", [])
            rows = preview.get("rows", [])
            target = preview.get("target_column")
            dist = preview.get("label_distribution", {})

            # Populate Target combo
            self.combo_target.clear()
            self.combo_target.addItems(cols)
            if target and target in cols:
                self.combo_target.setCurrentText(target)

            # Format distribution text
            if dist:
                dist_str = " · ".join([f"{k}: {v:,}" for k, v in dist.items()])
                self.lbl_dist.setText(f"Class Distribution: {dist_str}")
            else:
                self.lbl_dist.setText("Class Distribution: -")

            # Fill preview table
            self.table_preview.clear()
            self.table_preview.setColumnCount(len(cols))
            self.table_preview.setHorizontalHeaderLabels(cols)
            self.table_preview.setRowCount(len(rows))

            for r_idx, r_data in enumerate(rows):
                for c_idx, col_name in enumerate(cols):
                    val = str(r_data.get(col_name, ""))
                    item = QTableWidgetItem(val)
                    if col_name == target:
                        item.setForeground(QColor("#22d3ee"))
                    self.table_preview.setItem(r_idx, c_idx, item)

        except Exception as e:
            QMessageBox.warning(self, "Preview Notice", f"Could not load preview: {str(e)}")

    def _on_import_csv(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Intrusion Detection Dataset CSV",
            "",
            "CSV Files (*.csv);;All Files (*)"
        )
        if not file_path:
            return

        try:
            ds = DatasetService.import_csv_file(file_path)
            self.refresh_datasets()
            QMessageBox.information(
                self,
                "Import Successful",
                f"Dataset '{ds.name}' imported with {ds.row_count:,} rows and {ds.column_count} columns."
            )
        except Exception as e:
            QMessageBox.critical(self, "Import Failed", f"Error importing CSV: {str(e)}")

    def _on_load_sample(self, sample_key: str):
        try:
            ds = DatasetService.load_sample_dataset(sample_key)
            self.refresh_datasets()
            QMessageBox.information(
                self,
                "Sample Ingested",
                f"Sample benchmark '{ds.name}' loaded successfully ({ds.row_count:,} rows)."
            )
        except Exception as e:
            QMessageBox.warning(self, "Sample Load Warning", f"Could not load sample: {str(e)}")

    def _on_update_target(self):
        if not self.selected_dataset_id:
            return
        target = self.combo_target.currentText()
        if not target:
            return
        try:
            DatasetService.set_target_column(self.selected_dataset_id, target)
            self.refresh_datasets()
            self._load_preview(self.selected_dataset_id)
            QMessageBox.information(self, "Target Updated", f"Target column updated to '{target}'.")
        except Exception as e:
            QMessageBox.critical(self, "Error", str(e))

    def _on_delete_dataset(self, dataset_id: str):
        reply = QMessageBox.question(
            self,
            "Confirm Delete",
            "Are you sure you want to delete this dataset from the repository?",
            QMessageBox.Yes | QMessageBox.No
        )
        if reply == QMessageBox.Yes:
            DatasetService.delete_dataset(dataset_id)
            self.selected_dataset_id = None
            self.refresh_datasets()
