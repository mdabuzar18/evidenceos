from PySide6.QtCore import QSize, Qt, QSettings, QEasingCurve, QPropertyAnimation
from PySide6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QMainWindow,
    QPushButton, QStackedWidget, QVBoxLayout, QWidget, QGraphicsOpacityEffect,
)

from desktop.theme import DARK_THEME_QSS
from desktop.widgets.glass import (
    AmbientBackdrop, GlassButton, GlassNavList, GlassNavigationBar, GlassSidebar, GlassBadge,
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
        self.setStyleSheet(DARK_THEME_QSS)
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
        h.addSpacing(12)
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
            ("Domain Intelligence", "URL reputation lookups"),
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
        self.stack.addWidget(self.view_overview)
        self.view_datasets = DatasetsView()
        self.stack.addWidget(self.view_datasets)
        self.view_models = ModelsView()
        self.stack.addWidget(self.view_models)
        self.view_investigation = InvestigationView()
        self.view_investigation.set_reduced_motion(self.reduced_motion)
        self.stack.addWidget(self.view_investigation)
        self.view_explorer = ExplorerView()
        self.view_explorer.set_reduced_motion(self.reduced_motion)
        self.view_explorer.navigate_to_investigation.connect(self.open_investigation_for_case)
        self.stack.addWidget(self.view_explorer)
        self.view_explainability = ExplainabilityView()
        self.stack.addWidget(self.view_explainability)
        self.view_evaluation = EvaluationView()
        self.stack.addWidget(self.view_evaluation)
        self.view_domains = DomainReputationView()
        self.stack.addWidget(self.view_domains)
        self.view_reports = ReportsView()
        self.stack.addWidget(self.view_reports)
        self.view_settings = SettingsView()
        self.view_settings.chk_reduced_motion.setChecked(self.reduced_motion)
        self.view_settings.chk_reduced_motion.toggled.connect(self.set_reduced_motion)
        self.stack.addWidget(self.view_settings)
        body_layout.addWidget(self.stack, 1)
        root.addWidget(body, 1)

        self._update_advanced_tools_visibility()
        self.nav_list.setCurrentRow(0)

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

    def _on_refresh_all(self):
        self._on_tab_changed(self.stack.currentIndex())
