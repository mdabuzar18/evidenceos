import os
import json
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QFileDialog, QMessageBox, QComboBox, QSplitter, QFrame
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont
from desktop.services.dataset_service import DatasetService
from desktop.widgets.glass import GlassEvidenceCard, GlassInspectorPanel
from desktop.theme import MATERIALS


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

        # Header Bar & Actions (Liquid Glass)
        header_box = GlassInspectorPanel(material="regular")
        h_layout = QHBoxLayout(header_box)
        h_layout.setContentsMargins(12, 10, 12, 10)

        v_head = QVBoxLayout()
        lbl_head = QLabel("DATASET REPOSITORY & INGESTION TELEMETRY")
        lbl_head.setObjectName("sectionEyebrow")
        lbl_desc = QLabel("Ingest real or synthetic intrusion detection benchmark captures (.csv). Inspect schemas, select classification targets, and validate distributions.")
        lbl_desc.setObjectName("pageSubtitle")
        v_head.addWidget(lbl_head)
        v_head.addWidget(lbl_desc)
        h_layout.addLayout(v_head, stretch=1)

        btn_upload = QPushButton("Import Local CSV")
        btn_upload.clicked.connect(self._on_import_csv)
        h_layout.addWidget(btn_upload)

        btn_cicids = QPushButton("Import Original CICIDS2017 CSV...")
        btn_cicids.setObjectName("actionButton")
        btn_cicids.clicked.connect(self._on_import_cicids2017)
        h_layout.addWidget(btn_cicids)

        btn_sample_res = QPushButton("Load CICIDS2017 Research")
        btn_sample_res.setObjectName("quietAction")
        btn_sample_res.clicked.connect(lambda: self._on_load_sample("cicids2017_research"))
        h_layout.addWidget(btn_sample_res)

        btn_sample1 = QPushButton("Load Synthetic Sample")
        btn_sample1.setObjectName("quietAction")
        btn_sample1.clicked.connect(lambda: self._on_load_sample("cicids2017"))
        h_layout.addWidget(btn_sample1)

        btn_sample2 = QPushButton("Load UNSW-NB15 Sample")
        btn_sample2.setObjectName("quietAction")
        btn_sample2.clicked.connect(lambda: self._on_load_sample("unsw_nb15"))
        h_layout.addWidget(btn_sample2)

        btn_sample_zeek = QPushButton("Load Zeek Log Sample")
        btn_sample_zeek.setObjectName("quietAction")
        btn_sample_zeek.clicked.connect(lambda: self._on_load_sample("zeek_conn"))
        h_layout.addWidget(btn_sample_zeek)

        main_layout.addWidget(header_box)

        # Splitter: Top = Dataset Inventory; Bottom = Preview & Schema
        splitter = QSplitter(Qt.Vertical)

        # Top Box: Datasets Table
        top_box = GlassEvidenceCard()
        top_layout = QVBoxLayout(top_box)
        top_layout.setContentsMargins(12, 10, 12, 10)
        lbl_ds_title = QLabel("INGESTED DATASETS")
        lbl_ds_title.setObjectName("sectionEyebrow")
        top_layout.addWidget(lbl_ds_title)

        self.table_datasets = QTableWidget()
        self.table_datasets.setColumnCount(8)
        self.table_datasets.setHorizontalHeaderLabels([
            "Dataset Name", "Provenance / Type", "Filename", "Rows", "Cols", "Target Column", "Created At", "Actions"
        ])
        ds_h = self.table_datasets.horizontalHeader()
        ds_h.setSectionResizeMode(QHeaderView.Interactive)
        ds_h.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(2, QHeaderView.Stretch)
        ds_h.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        ds_h.setSectionResizeMode(7, QHeaderView.Fixed)
        self.table_datasets.setColumnWidth(7, 100)
        self.table_datasets.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_datasets.setSelectionMode(QTableWidget.SingleSelection)
        self.table_datasets.itemSelectionChanged.connect(self._on_dataset_selected)
        top_layout.addWidget(self.table_datasets)
        splitter.addWidget(top_box)

        # Bottom Box: Details & Preview Table
        bottom_box = GlassEvidenceCard()
        bottom_layout = QVBoxLayout(bottom_box)
        bottom_layout.setContentsMargins(12, 10, 12, 10)
        lbl_schema_title = QLabel("DATASET SCHEMA, PROVENANCE & RECORD INSPECTOR")
        lbl_schema_title.setObjectName("sectionEyebrow")
        bottom_layout.addWidget(lbl_schema_title)

        # Provenance / Integrity Bar
        self.lbl_provenance = QLabel("Provenance: -  |  SHA-256: -")
        self.lbl_provenance.setObjectName("monoMeta")
        self.lbl_provenance.setStyleSheet(f"color: {MATERIALS.text_secondary}; background: {MATERIALS.subsurface}; padding: 6px 10px; border-radius: 4px; border: 1px solid {MATERIALS.edge};")
        bottom_layout.addWidget(self.lbl_provenance)

        # Target Selector Row
        target_row = QHBoxLayout()
        lbl_t_tag = QLabel("Designated Target Label:")
        lbl_t_tag.setObjectName("monoMeta")
        target_row.addWidget(lbl_t_tag)
        self.combo_target = QComboBox()
        self.combo_target.setMinimumWidth(180)
        target_row.addWidget(self.combo_target)

        btn_set_target = QPushButton("Update Target")
        btn_set_target.setObjectName("actionButton")
        btn_set_target.clicked.connect(self._on_update_target)
        target_row.addWidget(btn_set_target)

        self.lbl_dist = QLabel("Distribution: -")
        self.lbl_dist.setObjectName("monoMeta")
        self.lbl_dist.setStyleSheet(f"color: {MATERIALS.accent}; font-family: monospace; font-size: 10px;")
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
            item_name.setForeground(QColor(MATERIALS.accent))

            # Provenance badge (Strict separation between synthetic benchmark and genuine research capture)
            if ds.is_synthetic:
                type_label = "SYNTHETIC BENCHMARK"
                type_color = MATERIALS.severity_high  # Amber
            elif ds.dataset_type == "cicids2017":
                type_label = "RESEARCH: CICIDS2017"
                type_color = MATERIALS.custody_verified  # Emerald
            elif ds.dataset_type == "unsw_nb15":
                type_label = "RESEARCH: UNSW-NB15"
                type_color = MATERIALS.accent  # Cyan
            else:
                type_label = (ds.dataset_type or "CUSTOM").upper()
                type_color = MATERIALS.text_secondary

            item_type = QTableWidgetItem(type_label)
            item_type.setForeground(QColor(type_color))
            item_type.setTextAlignment(Qt.AlignCenter)

            item_file = QTableWidgetItem(ds.filename)
            item_rows = QTableWidgetItem(f"{ds.row_count:,}" if ds.row_count else "0")
            item_cols = QTableWidgetItem(str(ds.column_count or 0))
            item_target = QTableWidgetItem(ds.target_column or "N/A")
            item_target.setForeground(QColor(MATERIALS.custody_verified if ds.target_column else MATERIALS.severity_high))

            created_str = str(ds.created_at)[:19] if ds.created_at else "-"
            item_date = QTableWidgetItem(created_str)

            self.table_datasets.setItem(row, 0, item_name)
            self.table_datasets.setItem(row, 1, item_type)
            self.table_datasets.setItem(row, 2, item_file)
            self.table_datasets.setItem(row, 3, item_rows)
            self.table_datasets.setItem(row, 4, item_cols)
            self.table_datasets.setItem(row, 5, item_target)
            self.table_datasets.setItem(row, 6, item_date)

            btn_del = QPushButton("Delete")
            btn_del.setStyleSheet("padding: 2px 6px; font-size: 10px; color: #f87171;")
            btn_del.clicked.connect(lambda _, d_id=ds.id: self._on_delete_dataset(d_id))
            self.table_datasets.setCellWidget(row, 7, btn_del)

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
            ds = DatasetService.get_dataset(dataset_id)
            cols = preview.get("columns", [])
            rows = preview.get("rows", [])
            target = preview.get("target_column")
            dist = preview.get("label_distribution", {})

            # Populate Provenance strip
            if ds:
                type_str = "SYNTHETIC BENCHMARK" if ds.is_synthetic else f"RESEARCH CAPTURE ({ds.dataset_type.upper()})"
                prov = json.loads(ds.provenance_json or "{}")
                source = prov.get("source", "Local Capture")
                sha = ds.sha256_hash or "N/A"
                sha_display = f"{sha[:16]}...{sha[-8:]}" if len(sha) == 64 else sha
                inf_dict = prov.get("infinity_detected", {})
                inf_count = sum(inf_dict.values()) if isinstance(inf_dict, dict) else 0
                self.lbl_provenance.setText(
                    f"Integrity: {type_str}  ·  Source: {source}  ·  SHA-256: {sha_display}  ·  Inf: {inf_count}  ·  Duplicates: {ds.duplicate_count or 0}"
                )
            else:
                self.lbl_provenance.setText("Provenance: -  |  SHA-256: -")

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

    def _on_import_cicids2017(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Genuine CICIDS2017 Network Flow CSV",
            "",
            "CSV Files (*.csv);;All Files (*)"
        )
        if not file_path:
            return

        file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
        sample_size = 50000 if file_size_mb > 20 else None

        try:
            ds = DatasetService.import_cicids2017_file(
                file_path=file_path,
                stratified_sample_size=sample_size,
                random_state=42
            )
            self.refresh_datasets()
            prov = json.loads(ds.provenance_json or "{}")
            sha = ds.sha256_hash or "N/A"
            QMessageBox.information(
                self,
                "CICIDS2017 Ingestion Succeeded",
                f"Successfully ingested genuine CICIDS2017 research dataset!\n\n"
                f"• Dataset Name: {ds.name}\n"
                f"• Records: {ds.row_count:,}\n"
                f"• Flow Features: {ds.column_count}\n"
                f"• Source SHA-256: {sha}\n"
                f"• Target Label: {ds.target_column}\n"
                f"• Sampling Strategy: {prov.get('sampling_strategy', 'Full')}"
            )
        except Exception as e:
            QMessageBox.critical(self, "CICIDS2017 Ingestion Failed", f"Validation / Ingestion Error: {str(e)}")

    def _on_import_csv(self):
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Intrusion Detection Dataset (CSV, Zeek Log, or PCAP)",
            "",
            "Network Telemetry (*.csv *.log *.tsv *.pcap *.pcapng);;CSV Files (*.csv);;Zeek Logs (*.log *.tsv);;Packet Captures (*.pcap *.pcapng);;All Files (*)"
        )
        if not file_path:
            return

        try:
            lower = file_path.lower()
            if lower.endswith((".pcap", ".pcapng")):
                ds = DatasetService.import_pcap_file(file_path)
            elif lower.endswith((".log", ".tsv")):
                ds = DatasetService.import_zeek_log_file(file_path)
            else:
                ds = DatasetService.import_csv_file(file_path)
            self.refresh_datasets()
            QMessageBox.information(
                self,
                "Import Successful",
                f"Dataset '{ds.name}' imported with {ds.row_count:,} rows and {ds.column_count} columns."
            )
        except Exception as e:
            QMessageBox.critical(self, "Import Failed", f"Error importing telemetry dataset: {str(e)}")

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
