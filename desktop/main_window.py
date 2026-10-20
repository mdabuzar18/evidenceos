import sys
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QStackedWidget, QListWidget, QListWidgetItem, QLineEdit, QPushButton,
    QStatusBar, QToolBar, QFrame, QSizePolicy
)
from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QIcon, QFont, QColor

from desktop.theme import DARK_THEME_QSS
from desktop.views.overview_view import OverviewView
from desktop.views.datasets_view import DatasetsView
from desktop.views.models_view import ModelsView
from desktop.views.investigation_view import InvestigationView
from desktop.views.explorer_view import ExplorerView
from desktop.views.explainability_view import ExplainabilityView
from desktop.views.reports_view import ReportsView
from desktop.views.evaluation_view import EvaluationView
from desktop.views.settings_view import SettingsView


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("EVIDENCEOS — Explainable Intrusion Detection & Incident Investigation Workbench")
        self.resize(1340, 860)
        self.setMinimumSize(1080, 700)

        # Apply Global Dark Graphite Theme
        self.setStyleSheet(DARK_THEME_QSS)

        self._init_ui()

    def _init_ui(self):
        central_widget = QWidget()
        self.setCentralWidget(central_widget)

        root_layout = QVBoxLayout(central_widget)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        # -------------------------------------------------------------
        # 1. Primary Global Application Header (Row 1)
        # -------------------------------------------------------------
        header_bar = QWidget()
        header_bar.setFixedHeight(52)
        header_bar.setStyleSheet("background-color: #0b101c; border-bottom: 1px solid #1e293b;")
        header_layout = QHBoxLayout(header_bar)
        header_layout.setContentsMargins(16, 0, 16, 0)
        header_layout.setSpacing(16)

        # Brand Title & Descriptor
        brand_container = QHBoxLayout()
        brand_container.setSpacing(8)
        lbl_brand = QLabel("EVIDENCEOS")
        lbl_brand.setStyleSheet("font-family: Georgia, serif; font-size: 16px; font-weight: 900; color: #ffffff; letter-spacing: 1px;")
        brand_container.addWidget(lbl_brand)

        lbl_badge = QLabel("FORENSIC WORKBENCH v2.4")
        lbl_badge.setStyleSheet("font-family: monospace; font-size: 9px; font-weight: bold; color: #06b6d4; background: #081528; border: 1px solid #0e7490; border-radius: 3px; padding: 2px 6px;")
        brand_container.addWidget(lbl_badge)
        header_layout.addLayout(brand_container)

        # Global Search Bar (Responsive with minimum & maximum constraints)
        self.txt_search = QLineEdit()
        self.txt_search.setPlaceholderText("Search evidence UIDs (EVD-...), IP addresses, MITRE techniques...")
        self.txt_search.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.txt_search.setMinimumWidth(220)
        self.txt_search.setMaximumWidth(460)
        header_layout.addWidget(self.txt_search)

        header_layout.addStretch(1)

        # System Health Indicators Strip
        health_container = QHBoxLayout()
        health_container.setSpacing(8)

        lbl_db = QLabel("● SQLite: OK")
        lbl_db.setStyleSheet("font-family: monospace; font-size: 10px; color: #10b981; background: #09121d; padding: 4px 8px; border-radius: 4px; border: 1px solid #1e293b;")
        health_container.addWidget(lbl_db)

        lbl_ai = QLabel("● AI: Active")
        lbl_ai.setStyleSheet("font-family: monospace; font-size: 10px; color: #22d3ee; background: #09121d; padding: 4px 8px; border-radius: 4px; border: 1px solid #1e293b;")
        health_container.addWidget(lbl_ai)

        lbl_engine = QLabel("● GUI: PySide6 Native")
        lbl_engine.setStyleSheet("font-family: monospace; font-size: 10px; color: #94a3b8; background: #09121d; padding: 4px 8px; border-radius: 4px; border: 1px solid #1e293b;")
        health_container.addWidget(lbl_engine)

        btn_refresh = QPushButton("Refresh")
        btn_refresh.setStyleSheet("padding: 4px 12px; font-size: 11px;")
        btn_refresh.clicked.connect(self._on_refresh_all)
        health_container.addWidget(btn_refresh)

        header_layout.addLayout(health_container)
        root_layout.addWidget(header_bar)

        # -------------------------------------------------------------
        # 2. Secondary Case Information & Action Toolbar (Row 2)
        # -------------------------------------------------------------
        case_bar = QWidget()
        case_bar.setFixedHeight(40)
        case_bar.setStyleSheet("background-color: #0c1220; border-bottom: 1px solid #1e293b;")
        case_layout = QHBoxLayout(case_bar)
        case_layout.setContentsMargins(16, 0, 16, 0)
        case_layout.setSpacing(12)

        lbl_case_prefix = QLabel("ACTIVE CASE:")
        lbl_case_prefix.setStyleSheet("font-family: monospace; font-size: 10px; font-weight: bold; color: #64748b;")
        case_layout.addWidget(lbl_case_prefix)

        case_badge = QLabel("#CASE-2026-0842  [VERIFIED]")
        case_badge.setStyleSheet("font-family: monospace; font-size: 11px; font-weight: bold; color: #22d3ee; background: #082238; padding: 2px 8px; border-radius: 3px; border: 1px solid #0284c7;")
        case_layout.addWidget(case_badge)

        lbl_case_desc = QLabel("Distributed Denial of Service & Port Reconnaissance Sweep (CICIDS2017)")
        lbl_case_desc.setStyleSheet("font-size: 11px; color: #cbd5e1;")
        case_layout.addWidget(lbl_case_desc)

        case_layout.addStretch(1)

        btn_quick_investigate = QPushButton("+ Run Event-Centric Investigation")
        btn_quick_investigate.setObjectName("actionButton")
        btn_quick_investigate.setStyleSheet("padding: 3px 10px; font-size: 11px;")
        btn_quick_investigate.clicked.connect(lambda: self.switch_tab(3))
        case_layout.addWidget(btn_quick_investigate)

        btn_quick_report = QPushButton("Export PDF Dossier")
        btn_quick_report.setStyleSheet("padding: 3px 10px; font-size: 11px;")
        btn_quick_report.clicked.connect(lambda: self.switch_tab(7))
        case_layout.addWidget(btn_quick_report)

        root_layout.addWidget(case_bar)

        # -------------------------------------------------------------
        # 3. Main Workspace: Sidebar Navigation + QStackedWidget
        # -------------------------------------------------------------
        body_widget = QWidget()
        body_layout = QHBoxLayout(body_widget)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)

        # Navigation Sidebar Panel
        sidebar_panel = QFrame()
        sidebar_panel.setFixedWidth(220)
        sidebar_panel.setStyleSheet("background-color: #090d16; border-right: 1px solid #1e293b;")
        sb_layout = QVBoxLayout(sidebar_panel)
        sb_layout.setContentsMargins(0, 8, 0, 8)
        sb_layout.setSpacing(4)

        lbl_nav_title = QLabel("  WORKBENCH NAVIGATION")
        lbl_nav_title.setStyleSheet("color: #475569; font-size: 9px; font-weight: bold; font-family: monospace; margin-bottom: 4px;")
        sb_layout.addWidget(lbl_nav_title)

        self.nav_list = QListWidget()
        self.nav_list.setObjectName("sidebarNav")
        self.nav_list.setFocusPolicy(Qt.NoFocus)

        nav_items = [
            ("◈  Security Overview", "Command Center & KPIs"),
            ("☷  Dataset Manager", "CSV Ingestion & Schema"),
            ("⚙  Model Training & Eval", "Scikit-Learn ML Pipeline"),
            ("🔬  Investigation Studio", "Event-Centric Multi-Agent Studio"),
            ("☍  Evidence Explorer", "Relationship Node Graph"),
            ("📈  Explainability & SHAP", "Feature Attribution Rankings"),
            ("📊  Research Evaluation", "Leak-Free Benchmarks & Ablations"),
            ("📄  Incident Reports", "ReportLab PDF & JSON Audit"),
            ("🛠  Settings & Diagnostics", "SQLite Row Counts & Config"),
        ]

        for title, tooltip in nav_items:
            item = QListWidgetItem(title)
            item.setToolTip(tooltip)
            item.setSizeHint(QSize(200, 38))
            self.nav_list.addItem(item)

        self.nav_list.currentRowChanged.connect(self._on_nav_row_changed)
        sb_layout.addWidget(self.nav_list, stretch=1)

        # Bottom Sidebar Status
        sb_footer = QFrame()
        sb_footer.setStyleSheet("background: #0b111e; border: 1px solid #1e293b; border-radius: 4px; margin: 8px; padding: 6px;")
        sb_footer_layout = QVBoxLayout(sb_footer)
        sb_footer_layout.setContentsMargins(4, 4, 4, 4)
        sb_footer_layout.setSpacing(2)

        lbl_f_title = QLabel("EVIDENCEOS RUNTIME")
        lbl_f_title.setStyleSheet("font-family: monospace; font-size: 9px; font-weight: bold; color: #64748b;")
        lbl_f_status = QLabel("10 AI Agents Standby\nSQLite ACID Store")
        lbl_f_status.setStyleSheet("font-family: monospace; font-size: 10px; color: #22d3ee;")
        sb_footer_layout.addWidget(lbl_f_title)
        sb_footer_layout.addWidget(lbl_f_status)
        sb_layout.addWidget(sb_footer)

        body_layout.addWidget(sidebar_panel)

        # Central Stacked Views
        self.stack = QStackedWidget()

        self.view_overview = OverviewView()
        self.view_overview.navigate_to_tab.connect(self.switch_tab)
        self.stack.addWidget(self.view_overview)

        self.view_datasets = DatasetsView()
        self.stack.addWidget(self.view_datasets)

        self.view_models = ModelsView()
        self.stack.addWidget(self.view_models)

        self.view_investigation = InvestigationView()
        self.stack.addWidget(self.view_investigation)

        self.view_explorer = ExplorerView()
        self.stack.addWidget(self.view_explorer)

        self.view_explainability = ExplainabilityView()
        self.stack.addWidget(self.view_explainability)

        self.view_evaluation = EvaluationView()
        self.stack.addWidget(self.view_evaluation)

        self.view_reports = ReportsView()
        self.stack.addWidget(self.view_reports)

        self.view_settings = SettingsView()
        self.stack.addWidget(self.view_settings)

        body_layout.addWidget(self.stack, stretch=1)
        root_layout.addWidget(body_widget, stretch=1)

        # Status Bar
        status_bar = QStatusBar()
        status_bar.setStyleSheet("background-color: #0b101c; color: #94a3b8; font-family: monospace; font-size: 10px; border-top: 1px solid #1e293b; padding: 2px 8px;")
        status_bar.showMessage("EVIDENCEOS Forensic Runtime Active  ·  SQLite Local ACID Store  ·  No Web/Browser Dependency")
        self.setStatusBar(status_bar)

        # Set default selection
        self.nav_list.setCurrentRow(0)

    def switch_tab(self, index: int):
        if 0 <= index < self.stack.count():
            if self.nav_list.currentRow() != index:
                self.nav_list.setCurrentRow(index)
            else:
                self.stack.setCurrentIndex(index)
                self._on_tab_changed(index)

    def _on_nav_row_changed(self, index: int):
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            self._on_tab_changed(index)

    def _on_tab_changed(self, index: int):
        # Auto-refresh relevant view on switch
        if index == 0:
            self.view_overview.refresh_telemetry()
        elif index == 1:
            self.view_datasets.refresh_datasets()
        elif index == 2:
            self.view_models.refresh_models()
        elif index == 3:
            self.view_investigation.refresh_investigations()
        elif index == 5:
            self.view_explainability.refresh_models()
        elif index == 6:
            self.view_reports.refresh_reports()
        elif index == 7:
            self.view_settings.refresh_stats()

    def _on_refresh_all(self):
        idx = self.stack.currentIndex()
        self._on_tab_changed(idx)
        self.statusBar().showMessage("All telemetry and database registries refreshed.", 3000)
