from typing import Optional
from PySide6.QtCore import QSize, Qt, QSettings, QEasingCurve, QPropertyAnimation
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
    QPushButton, QStackedWidget, QVBoxLayout, QWidget, QGraphicsOpacityEffect,
)

from desktop.theme import DARK_THEME_QSS, LIGHT_THEME_QSS, set_theme_palette, MATERIALS
from desktop.widgets.glass import (
    AmbientBackdrop, GlassButton, GlassNavList, GlassNavigationBar, GlassSidebar, GlassBadge, GlisseMaterial,
)
from desktop.widgets.animation_helpers import AnimationManager, FadingStackedWidget
from desktop.views.datasets_view import DatasetsView
from desktop.views.domain_view import DomainReputationView
from desktop.views.evaluation_view import EvaluationView
from desktop.views.explainability_view import ExplainabilityView
from desktop.views.explorer_view import ExplorerView
from desktop.views.investigation_view import InvestigationView
from desktop.views.models_view import ModelsView
from desktop.views.overview_view import OverviewView
from desktop.views.reports_view import ReportsView
from desktop.views.settings_view import SettingsView


class MainWindow(QMainWindow):
    """Native EVIDENCEOS workstation with four primary destinations."""

    PRIMARY = {0, 3, 8, 9}
    ADVANCED = {1, 2, 4, 5, 6, 7}

    def __init__(self):
        super().__init__()
        self.setWindowTitle("EVIDENCEOS — Digital Forensics Workbench")
        self.resize(1280, 820)
        self.setMinimumSize(900, 620)
        self._advanced_expanded = False
        self._settings = QSettings("EVIDENCEOS", "EVIDENCEOS Forensics")
        self.reduced_motion = self._settings.value("accessibility/reduced_motion", False, type=bool)
        AnimationManager.instance().set_reduced_motion(self.reduced_motion)
        self._has_animated_entrance = False
        self.is_light_mode = self._settings.value("appearance/light_mode", False, type=bool)
        set_theme_palette(self.is_light_mode)
        GlisseMaterial.set_theme(self.is_light_mode)
        self.setStyleSheet(LIGHT_THEME_QSS if self.is_light_mode else DARK_THEME_QSS)
        self._init_ui()

    def _init_ui(self):
        central = AmbientBackdrop()
        central.setObjectName("ambientBackdrop")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(12, 10, 12, 12)
        root.setSpacing(10)

        header = GlassNavigationBar()
        header.setFixedHeight(48)
        h = QHBoxLayout(header)
        h.setContentsMargins(18, 0, 18, 0)
        brand = QLabel("EVIDENCEOS")
        brand.setObjectName("brandMark")
        h.addWidget(brand)
        h.addSpacing(14)

        divider = QLabel("·")
        divider.setStyleSheet("color: #334155; font-size: 14px;")
        h.addWidget(divider)
        h.addSpacing(10)

        self.location_label = QLabel("Alerts")
        self.location_label.setObjectName("locationLabel")
        h.addWidget(self.location_label)
        h.addStretch(1)

        self.status_label = GlassBadge("LOCAL · SQLITE", category="custody", variant="verified")
        self.status_label.setObjectName("systemStatus")
        h.addWidget(self.status_label)
        h.addSpacing(6)

        self.lbl_job_status = GlassBadge("JOB RUNNING", category="ai", variant="ai")
        self.lbl_job_status.setVisible(False)
        h.addWidget(self.lbl_job_status)
        h.addSpacing(6)

        self.btn_cmd_palette = GlassButton("⌘K  Search")
        self.btn_cmd_palette.setObjectName("btnHeaderSearch")
        self.btn_cmd_palette.setToolTip("Open Global Search & Command Palette (Ctrl+K)")
        self.btn_cmd_palette.clicked.connect(self.open_command_palette)
        h.addWidget(self.btn_cmd_palette)
        h.addSpacing(6)

        self.btn_header_faq = GlassButton("?  Help & FAQ")
        self.btn_header_faq.setObjectName("btnHeaderFAQ")
        self.btn_header_faq.setStyleSheet("padding: 2px 10px; font-size: 10px; font-weight: bold; color: #38bdf8;")
        self.btn_header_faq.clicked.connect(self.open_faq_dialog)
        h.addWidget(self.btn_header_faq)
        h.addSpacing(6)

        self.btn_header_scenarios = GlassButton("🎯  Guided Tour")
        self.btn_header_scenarios.setObjectName("btnHeaderScenarios")
        self.btn_header_scenarios.setStyleSheet("padding: 2px 10px; font-size: 10px; font-weight: bold; color: #10b981;")
        self.btn_header_scenarios.clicked.connect(self.open_scenarios_dialog)
        h.addWidget(self.btn_header_scenarios)
        h.addSpacing(6)

        self.btn_header_arch = GlassButton("🏛  Architecture")
        self.btn_header_arch.setObjectName("btnHeaderArch")
        self.btn_header_arch.setStyleSheet("padding: 2px 10px; font-size: 10px; font-weight: bold; color: #a855f7;")
        self.btn_header_arch.clicked.connect(self.open_architecture_dialog)
        h.addWidget(self.btn_header_arch)
        h.addSpacing(6)

        self.btn_theme_toggle = GlassButton("🌙  Dark Mode" if self.is_light_mode else "☀  Light Mode")
        self.btn_theme_toggle.setObjectName("btnHeaderTheme")
        self.btn_theme_toggle.setStyleSheet(
            "padding: 2px 10px; font-size: 10px; font-weight: bold; color: #0284c7;" if self.is_light_mode
            else "padding: 2px 10px; font-size: 10px; font-weight: bold; color: #f59e0b;"
        )
        self.btn_theme_toggle.setToolTip("Toggle between Dark Obsidian Mode and Light Mode")
        self.btn_theme_toggle.clicked.connect(lambda: self.toggle_theme())
        h.addWidget(self.btn_theme_toggle)
        h.addSpacing(10)

        self.system_notice = QLabel("")
        self.system_notice.setObjectName("systemNotice")
        h.addWidget(self.system_notice)
        root.addWidget(header)

        body = QWidget()
        body_layout = QHBoxLayout(body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(12)

        sidebar = GlassSidebar()
        sidebar.setFixedWidth(202)
        side = QVBoxLayout(sidebar)
        side.setContentsMargins(10, 15, 10, 12)
        side.setSpacing(5)
        section = QLabel("WORKSPACE")
        section.setObjectName("navSectionLabel")
        side.addWidget(section)

        self.nav_list = GlassNavList()
        self.nav_list.setObjectName("sidebarNav")
        self.nav_list.setFocusPolicy(Qt.StrongFocus)
        self.nav_list.set_reduced_motion(self.reduced_motion)
        labels = [
            ("Alerts", "Event queue"),
            ("Dataset Manager", "CSV ingestion and schema"),
            ("Model Training", "Detection model registry"),
            ("Investigations", "Case review workspace"),
            ("Evidence Explorer", "Evidence relationships"),
            ("Explainability & SHAP", "Model attribution"),
            ("Research Evaluation", "Evaluation and ablations"),
            ("Threat Intelligence", "IOC triage & reputation enrichment"),
            ("Reports", "Investigation dossiers"),
            ("Settings", "Providers and preferences"),
        ]
        for title, tip in labels:
            item = QListWidgetItem(title)
            item.setToolTip(tip)
            item.setSizeHint(QSize(184, 34))
            self.nav_list.addItem(item)
        self.nav_list.currentRowChanged.connect(self._on_nav_row_changed)
        side.addWidget(self.nav_list, 1)

        self.btn_toggle_advanced = GlassButton("＋  Advanced Tools")
        self.btn_toggle_advanced.setObjectName("advancedToggle")
        self.btn_toggle_advanced.setCheckable(True)
        self.btn_toggle_advanced.setProperty("reducedMotion", self.reduced_motion)
        self.btn_toggle_advanced.toggled.connect(self._toggle_advanced_tools)
        side.addWidget(self.btn_toggle_advanced)
        body_layout.addWidget(sidebar)

        self.stack = FadingStackedWidget()
        self.stack.set_reduced_motion(self.reduced_motion)
        self.view_overview = OverviewView()
        self.view_overview.fingerprint.path.set_reduced_motion(self.reduced_motion)
        self.view_overview.investigate_event.connect(self.open_investigation_for_alert)
        if hasattr(self.view_overview, "enrich_target"):
            self.view_overview.enrich_target.connect(lambda target: self.open_threat_intel_for_target(target))
        self.stack.addWidget(self.view_overview)
        self.view_datasets = DatasetsView()
        self.stack.addWidget(self.view_datasets)
        self.view_models = ModelsView()
        self.view_models.job_status_changed.connect(self.set_background_job)
        self.stack.addWidget(self.view_models)
        self.view_investigation = InvestigationView()
        self.view_investigation.set_reduced_motion(self.reduced_motion)
        if hasattr(self.view_investigation, "enrich_ioc"):
            self.view_investigation.enrich_ioc.connect(self.open_threat_intel_for_target)
        self.stack.addWidget(self.view_investigation)
        self.view_explorer = ExplorerView()
        self.view_explorer.set_reduced_motion(self.reduced_motion)
        self.view_explorer.navigate_to_investigation.connect(self.open_investigation_for_case)
        self.stack.addWidget(self.view_explorer)
        self.view_explainability = ExplainabilityView()
        self.view_explainability.job_status_changed.connect(self.set_background_job)
        self.stack.addWidget(self.view_explainability)
        self.view_evaluation = EvaluationView()
        self.stack.addWidget(self.view_evaluation)
        self.view_domains = DomainReputationView()
        if hasattr(self.view_domains, "request_faq"):
            self.view_domains.request_faq.connect(self.open_faq_dialog)
        self.stack.addWidget(self.view_domains)
        self.view_reports = ReportsView()
        self.view_reports.set_theme_mode(self.is_light_mode)
        self.stack.addWidget(self.view_reports)
        self.view_settings = SettingsView()
        self.view_settings.chk_reduced_motion.setChecked(self.reduced_motion)
        self.view_settings.chk_reduced_motion.toggled.connect(self.set_reduced_motion)
        if hasattr(self.view_settings, "chk_light_mode"):
            self.view_settings.chk_light_mode.setChecked(self.is_light_mode)
            self.view_settings.chk_light_mode.toggled.connect(self.toggle_theme)
        if hasattr(self.view_settings, "request_faq"):
            self.view_settings.request_faq.connect(lambda: self.open_faq_dialog(""))
        self.stack.addWidget(self.view_settings)
        body_layout.addWidget(self.stack, 1)
        root.addWidget(body, 1)

        self._update_advanced_tools_visibility()
        self.nav_list.setCurrentRow(0)

        # Global keyboard shortcuts
        QShortcut(QKeySequence("Ctrl+K"), self, activated=self.open_command_palette)
        QShortcut(QKeySequence("Ctrl+L"), self, activated=lambda: self.toggle_theme())
        QShortcut(QKeySequence("Ctrl+R"), self, activated=lambda: self._on_tab_changed(self.stack.currentIndex()))

    def showEvent(self, event):
        super().showEvent(event)
        if not self._has_animated_entrance and not self.reduced_motion:
            self._has_animated_entrance = True
            self._play_entrance_animation()

    def _play_entrance_animation(self):
        central = self.centralWidget()
        if central is None:
            return
        effect = QGraphicsOpacityEffect(central)
        effect.setOpacity(0.0)
        central.setGraphicsEffect(effect)

        anim = QPropertyAnimation(effect, b"opacity", self)
        anim.setDuration(AnimationManager.instance().duration_normal)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)

        def _cleanup():
            if central.graphicsEffect() is effect:
                central.setGraphicsEffect(None)

        anim.finished.connect(_cleanup)
        anim.start(QPropertyAnimation.DeleteWhenStopped)

    def set_reduced_motion(self, enabled: bool):
        """Persist the accessibility preference and apply it to navigation feedback."""
        self.reduced_motion = bool(enabled)
        self._settings.setValue("accessibility/reduced_motion", self.reduced_motion)
        AnimationManager.instance().set_reduced_motion(self.reduced_motion)
        self.nav_list.set_reduced_motion(self.reduced_motion)
        self.stack.set_reduced_motion(self.reduced_motion)
        self.btn_toggle_advanced.setProperty("reducedMotion", self.reduced_motion)
        self.view_overview.fingerprint.path.set_reduced_motion(self.reduced_motion)
        self.view_investigation.set_reduced_motion(self.reduced_motion)
        self.view_explorer.set_reduced_motion(self.reduced_motion)

    def toggle_theme(self, force_light: Optional[bool] = None):
        """Toggle or set the global workbench theme between Dark Obsidian and High-Contrast Light Mode."""
        if force_light is not None:
            self.is_light_mode = bool(force_light)
        else:
            self.is_light_mode = not self.is_light_mode

        self._settings.setValue("appearance/light_mode", self.is_light_mode)
        set_theme_palette(self.is_light_mode)
        GlisseMaterial.set_theme(self.is_light_mode)
        qss = LIGHT_THEME_QSS if self.is_light_mode else DARK_THEME_QSS
        self.setStyleSheet(qss)

        self.btn_theme_toggle.setText("🌙  Dark Mode" if self.is_light_mode else "☀  Light Mode")
        self.btn_theme_toggle.setStyleSheet(
            "padding: 2px 10px; font-size: 10px; font-weight: bold; color: #0284c7;" if self.is_light_mode
            else "padding: 2px 10px; font-size: 10px; font-weight: bold; color: #f59e0b;"
        )

        # Update all badges in place
        for badge in self.findChildren(GlassBadge):
            badge._update_style()

        # Update all MetricCards
        from desktop.widgets.metric_card import MetricCard
        for mc in self.findChildren(MetricCard):
            mc.update_theme()

        # Sync Settings view checkbox if present
        if hasattr(self, "view_settings") and hasattr(self.view_settings, "chk_light_mode"):
            self.view_settings.chk_light_mode.blockSignals(True)
            self.view_settings.chk_light_mode.setChecked(self.is_light_mode)
            self.view_settings.chk_light_mode.blockSignals(False)

        # Sync Reports view document viewer theme
        if hasattr(self, "view_reports") and hasattr(self.view_reports, "set_theme_mode"):
            self.view_reports.set_theme_mode(self.is_light_mode)

        if hasattr(self, "view_investigation") and hasattr(self.view_investigation, "update_theme"):
            self.view_investigation.update_theme()

        if hasattr(self, "view_evaluation") and hasattr(self.view_evaluation, "update_theme"):
            self.view_evaluation.update_theme()

        if hasattr(self, "view_settings") and hasattr(self.view_settings, "update_theme"):
            self.view_settings.update_theme()

        if hasattr(self, "view_overview") and hasattr(self.view_overview, "update_theme"):
            self.view_overview.update_theme()

        if hasattr(self, "view_models") and hasattr(self.view_models, "update_theme"):
            self.view_models.update_theme()

        if hasattr(self, "view_explainability") and hasattr(self.view_explainability, "update_theme"):
            self.view_explainability.update_theme()

        if hasattr(self, "view_explorer") and hasattr(self.view_explorer, "update_theme"):
            self.view_explorer.update_theme()

        # Repaint central container and active views
        if self.centralWidget():
            self.centralWidget().update()
        self.update()

    def set_background_job(self, label: Optional[str]):
        """Shows or hides the header background job indicator pill."""
        if label:
            self.lbl_job_status.set_badge(label, category="ai", variant="ai")
            self.lbl_job_status.setVisible(True)
        else:
            self.lbl_job_status.setVisible(False)

    def open_command_palette(self):
        from desktop.widgets.command_palette import CommandPaletteDialog
        dlg = CommandPaletteDialog(self)
        dlg.navigate_tab.connect(self.switch_tab)
        dlg.open_alert.connect(self.open_investigation_for_alert)
        dlg.open_case.connect(self.open_investigation_for_case)
        dlg.open_threat_intel.connect(lambda t: self.open_threat_intel_for_target(t))
        dlg.exec()

    def _toggle_advanced_tools(self, expanded: bool):
        self._advanced_expanded = expanded
        self._update_advanced_tools_visibility()

    def _update_advanced_tools_visibility(self):
        for idx in self.ADVANCED:
            self.nav_list.item(idx).setHidden(not self._advanced_expanded)
        self.btn_toggle_advanced.setText(
            "－  Advanced Tools" if self._advanced_expanded else "＋  Advanced Tools"
        )

    def switch_tab(self, index: int):
        if not 0 <= index < self.stack.count():
            return
        if index in self.ADVANCED and not self._advanced_expanded:
            self.btn_toggle_advanced.setChecked(True)
        if self.nav_list.currentRow() != index:
            self.nav_list.setCurrentRow(index)
        else:
            self._on_tab_changed(index)

    def _on_nav_row_changed(self, index: int):
        if 0 <= index < self.stack.count():
            self.stack.setCurrentIndex(index)
            self.location_label.setText(self.nav_list.item(index).text())
            self._on_tab_changed(index)

    def _on_tab_changed(self, index: int):
        if index == 0:
            self.view_overview.refresh_telemetry()
        elif index == 1:
            self.view_datasets.refresh_datasets()
        elif index == 2:
            self.view_models.refresh_models()
        elif index == 3:
            self.view_investigation.refresh_investigations()
        elif index == 4:
            self.view_explorer.refresh_cases()
        elif index == 5:
            self.view_explainability.refresh_models()
        elif index == 6:
            self.view_evaluation.refresh_all()
        elif index == 7:
            self.view_domains.refresh_history()
        elif index == 8:
            self.view_reports.refresh_reports()
        elif index == 9:
            self.view_settings.refresh_stats()

    def open_investigation_for_alert(self, alert_id: str):
        if not alert_id:
            self.system_notice.setText("Select a persisted alert before opening an investigation.")
            return
        self.system_notice.clear()
        self.view_investigation.set_alert_id(alert_id)
        self.switch_tab(3)

    def open_investigation_for_case(self, inv_id: str):
        if not inv_id:
            return
        self.system_notice.clear()
        self.view_investigation.selected_inv_id = inv_id
        self.view_investigation.refresh_investigations()
        self.switch_tab(3)

    def open_threat_intel_for_target(self, target: str, case_id: Optional[str] = None):
        if not target:
            return
        self.system_notice.clear()
        self.btn_toggle_advanced.setChecked(True)
        self.switch_tab(7)
        self.view_domains.set_target(target, case_id)

    def _on_refresh_all(self):
        self._on_tab_changed(self.stack.currentIndex())

    def open_faq_dialog(self, initial_query: str = ""):
        from desktop.views.faq_view import FAQDialog
        if not hasattr(self, "_faq_dialog") or self._faq_dialog is None:
            self._faq_dialog = FAQDialog(self)
        if initial_query and isinstance(initial_query, str):
            self._faq_dialog.faq_view.txt_search.setText(initial_query)
        self._faq_dialog.show()
        self._faq_dialog.raise_()
        self._faq_dialog.activateWindow()

    def open_scenarios_dialog(self):
        from desktop.views.scenario_dialog import ScenarioTourDialog
        dlg = ScenarioTourDialog(self)
        dlg.navigate_to_tab.connect(lambda idx: self.nav_list.setCurrentRow(idx))
        dlg.exec()

    def open_architecture_dialog(self):
        from desktop.views.scenario_dialog import ArchitectureDefenseDialog
        dlg = ArchitectureDefenseDialog(self)
        dlg.exec()
