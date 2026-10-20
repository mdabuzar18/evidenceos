import os
import shutil
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QGroupBox,
    QTableWidget, QTableWidgetItem, QHeaderView, QPushButton,
    QTextEdit, QMessageBox, QFileDialog, QSplitter
)
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QColor, QDesktopServices

from desktop.services.report_service import ReportService
from desktop.services.agent_service import AgentService


class ReportsView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.selected_report_id = None
        self._init_ui()
        self.refresh_reports()

    def _init_ui(self):
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        header_box = QGroupBox("Forensic Incident Dossiers & Audit Export")
        h_layout = QHBoxLayout(header_box)

        lbl = QLabel("Compiles verified cryptographic evidence digests, multi-agent findings, and SHAP decision bounds into formal audit-ready PDF and JSON dossiers.")
        lbl.setStyleSheet("color: #94a3b8; font-size: 11px;")
        h_layout.addWidget(lbl, stretch=1)

        btn_gen = QPushButton("Generate Audit Dossier for Active Case")
        btn_gen.setObjectName("actionButton")
        btn_gen.clicked.connect(self._on_generate_active_case)
        h_layout.addWidget(btn_gen)

        main_layout.addWidget(header_box)

        splitter = QSplitter(Qt.Vertical)

        # Top: Reports Inventory Table
        top_box = QGroupBox("Generated Incident Dossiers")
        top_layout = QVBoxLayout(top_box)

        self.table_reports = QTableWidget()
        self.table_reports.setColumnCount(6)
        self.table_reports.setHorizontalHeaderLabels([
            "Dossier Title", "Severity", "Status", "Generated At", "PDF Dossier", "Export"
        ])
        rh = self.table_reports.horizontalHeader()
        rh.setSectionResizeMode(QHeaderView.Interactive)
        rh.setSectionResizeMode(0, QHeaderView.Stretch)
        rh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        rh.setSectionResizeMode(4, QHeaderView.Fixed)
        rh.setSectionResizeMode(5, QHeaderView.Fixed)
        self.table_reports.setColumnWidth(4, 95)
        self.table_reports.setColumnWidth(5, 95)
        self.table_reports.setSelectionBehavior(QTableWidget.SelectRows)
        self.table_reports.setSelectionMode(QTableWidget.SingleSelection)
        self.table_reports.itemSelectionChanged.connect(self._on_report_selected)
        top_layout.addWidget(self.table_reports)

        splitter.addWidget(top_box)

        # Bottom: JSON Dossier Text Inspector
        bottom_box = QGroupBox("Structured JSON Audit Payload")
        bottom_layout = QVBoxLayout(bottom_box)

        self.txt_json = QTextEdit()
        self.txt_json.setReadOnly(True)
        self.txt_json.setStyleSheet("font-family: monospace; font-size: 10px; background: #090e1a; color: #cbd5e1;")
        bottom_layout.addWidget(self.txt_json)

        splitter.addWidget(bottom_box)
        splitter.setStretchFactor(0, 1)
        splitter.setStretchFactor(1, 1)

        main_layout.addWidget(splitter)

    def refresh_reports(self):
        reports = ReportService.list_reports()
        if not reports:
            # Auto-generate baseline demo report if empty
            invs = AgentService.list_investigations()
            if invs:
                try:
                    ReportService.generate_report(invs[0].id)
                    reports = ReportService.list_reports()
                except Exception:
                    pass

        self.table_reports.setRowCount(len(reports))
        for r_idx, rep in enumerate(reports):
            item_title = QTableWidgetItem(rep.title)
            item_title.setData(Qt.UserRole, rep)
            item_title.setForeground(QColor("#22d3ee"))

            item_sev = QTableWidgetItem(rep.severity.upper())
            item_sev.setForeground(QColor("#ef4444" if rep.severity == "high" else "#f59e0b"))

            item_st = QTableWidgetItem(rep.status.upper())
            item_st.setForeground(QColor("#10b981"))

            date_str = str(rep.created_at)[:19] if rep.created_at else "-"
            item_date = QTableWidgetItem(date_str)

            self.table_reports.setItem(r_idx, 0, item_title)
            self.table_reports.setItem(r_idx, 1, item_sev)
            self.table_reports.setItem(r_idx, 2, item_st)
            self.table_reports.setItem(r_idx, 3, item_date)

            btn_open = QPushButton("Open PDF")
            btn_open.setStyleSheet("padding: 2px 8px; font-size: 10px;")
            btn_open.clicked.connect(lambda _, p=rep.pdf_path: self._on_open_pdf(p))
            self.table_reports.setCellWidget(r_idx, 4, btn_open)

            btn_exp = QPushButton("Export...")
            btn_exp.setStyleSheet("padding: 2px 8px; font-size: 10px;")
            btn_exp.clicked.connect(lambda _, p=rep.pdf_path: self._on_export_pdf(p))
            self.table_reports.setCellWidget(r_idx, 5, btn_exp)

        if reports:
            self.table_reports.selectRow(0)

    def _on_report_selected(self):
        items = self.table_reports.selectedItems()
        if not items:
            return
        rep = items[0].data(Qt.UserRole)
        if not rep or not rep.json_path or not os.path.exists(rep.json_path):
            return

        try:
            with open(rep.json_path, "r", encoding="utf-8") as f:
                content = f.read()
            self.txt_json.setText(content)
        except Exception as e:
            self.txt_json.setText(f"Error reading JSON dossier: {str(e)}")

    def _on_open_pdf(self, pdf_path: str):
        if not pdf_path or not os.path.exists(pdf_path):
            QMessageBox.warning(self, "PDF Missing", f"PDF file not found at {pdf_path}")
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(pdf_path))

    def _on_export_pdf(self, pdf_path: str):
        if not pdf_path or not os.path.exists(pdf_path):
            QMessageBox.warning(self, "PDF Missing", "PDF file not found.")
            return

        dest, _ = QFileDialog.getSaveFileName(
            self,
            "Export Forensic PDF Dossier",
            os.path.basename(pdf_path),
            "PDF Files (*.pdf)"
        )
        if dest:
            shutil.copyfile(pdf_path, dest)
            QMessageBox.information(self, "Exported", f"Dossier successfully saved to:\n{dest}")

    def _on_generate_active_case(self):
        invs = AgentService.list_investigations()
        if not invs:
            QMessageBox.warning(self, "Case Required", "No active investigation cases available to report.")
            return

        try:
            rep = ReportService.generate_report(invs[0].id)
            self.refresh_reports()
            QMessageBox.information(
                self,
                "Report Synthesized",
                f"Generated formal incident dossier:\n{rep.pdf_path}\nReady for forensic audit sign-off."
            )
        except Exception as e:
            QMessageBox.critical(self, "Report Error", str(e))
