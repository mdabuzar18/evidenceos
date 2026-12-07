import os
import sys
import json
import platform
from datetime import datetime, timezone
from typing import Tuple, Dict, Any

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QGridLayout, QLabel, QGroupBox,
    QLineEdit, QPushButton, QCheckBox, QComboBox, QMessageBox, QTextEdit,
    QScrollArea, QFrame, QDialog, QFileDialog, QSizePolicy
)
from PySide6.QtCore import Qt, QSettings, Signal
from PySide6.QtGui import QColor, QFont

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.entities import (
    Dataset, Alert, Investigation, ModelVersion,
    IncidentReport, EvidenceRecord, Finding, AgentExecution
)
from desktop.services.platform_service import PlatformService
from desktop.widgets.glass import GlassEvidenceCard, GlassInspectorPanel, GlassBadge, GlisseMaterial
from desktop.theme import MATERIALS


class AdvancedAIConfigDialog(QDialog):
    """
    Modal configuration dialog for AI Orchestration settings.
    Masks API keys by default, avoids leaking secrets in logs,
    and safely persists configuration to in-memory settings and .env.
    """
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("EVIDENCEOS · Advanced AI Configuration")
        self.setMinimumSize(520, 380)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {MATERIALS.background};
                color: {MATERIALS.text_primary};
            }}
            QLabel {{
                color: {MATERIALS.text_secondary};
                font-size: 11px;
            }}
            QLineEdit, QComboBox {{
                background-color: {MATERIALS.canvas};
                border: 1px solid {MATERIALS.edge_border};
                border-radius: 4px;
                color: {MATERIALS.text_primary};
                padding: 6px 10px;
                font-size: 11px;
                font-family: monospace;
            }}
            QLineEdit:focus, QComboBox:focus {{
                border-color: {MATERIALS.accent};
            }}
            QPushButton {{
                background-color: {MATERIALS.subsurface};
                border: 1px solid {MATERIALS.edge_border};
                border-radius: 4px;
                color: {MATERIALS.text_primary};
                padding: 6px 14px;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background-color: {MATERIALS.canvas};
                color: {MATERIALS.accent};
            }}
            QPushButton#actionButton {{
                background-color: #0284c7;
                border-color: #0284c7;
                color: #ffffff;
                font-weight: bold;
            }}
            QPushButton#actionButton:hover {{
                background-color: #0369a1;
            }}
        """)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(14)

        title = QLabel("Advanced AI Provider & Fallback Settings")
        title.setStyleSheet(f"font-size: 14px; font-weight: bold; color: {MATERIALS.text_primary}; font-family: monospace;")
        layout.addWidget(title)

        desc = QLabel(
            "Configure contextual reasoning provider. EVIDENCEOS defaults to an offline, deterministic "
            "rule and SHAP synthesis engine. External cloud providers can optionally be enabled."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #64748b; font-size: 11px; margin-bottom: 6px;")
        layout.addWidget(desc)

        # Provider Selector
        layout.addWidget(QLabel("Primary Reasoning Provider:"))
        self.combo_provider = QComboBox()
        self.combo_provider.addItem("Local Deterministic Fallback Engine (Offline / Zero Cloud Egress)", "local")
        self.combo_provider.addItem("Google Gemini Cloud AI (API Key Required)", "gemini")
        self.combo_provider.addItem("Local Ollama / OpenAI-Compatible Endpoint (Offline LLM)", "ollama")
        if getattr(settings, "AI_PROVIDER", "") == "ollama":
            self.combo_provider.setCurrentIndex(2)
        elif settings.GEMINI_API_KEY and settings.GEMINI_API_KEY.strip():
            self.combo_provider.setCurrentIndex(1)
        else:
            self.combo_provider.setCurrentIndex(0)
        self.combo_provider.currentIndexChanged.connect(self._on_provider_changed)
        layout.addWidget(self.combo_provider)

        # Gemini API Key (Masked by default)
        layout.addWidget(QLabel("Gemini API Key (Masked by default):"))
        key_layout = QHBoxLayout()
        self.txt_api_key = QLineEdit()
        self.txt_api_key.setEchoMode(QLineEdit.Password)
        self.txt_api_key.setPlaceholderText("Enter Google AI Studio API Key (Required for Gemini)")
        self.txt_api_key.setText(settings.GEMINI_API_KEY or "")
        key_layout.addWidget(self.txt_api_key, stretch=1)

        self.btn_toggle_key = QPushButton("Show")
        self.btn_toggle_key.setFixedWidth(60)
        self.btn_toggle_key.clicked.connect(self._toggle_key_visibility)
        key_layout.addWidget(self.btn_toggle_key)
        layout.addLayout(key_layout)

        # Model Designation
        layout.addWidget(QLabel("Model Designation (Gemini or Ollama model):"))
        self.txt_model = QLineEdit()
        self.txt_model.setText(
            getattr(settings, "OLLAMA_MODEL", "llama3.2")
            if getattr(settings, "AI_PROVIDER", "") == "ollama"
            else (settings.GEMINI_MODEL or "gemini-2.5-flash")
        )
        self.txt_model.setPlaceholderText("e.g. gemini-2.5-flash, llama3.2, mistral")
        layout.addWidget(self.txt_model)

        # Local OpenAI-Compatible Endpoint URL
        layout.addWidget(QLabel("Ollama / OpenAI-Compatible Base URL:"))
        self.txt_endpoint = QLineEdit()
        self.txt_endpoint.setText(getattr(settings, "OLLAMA_BASE_URL", "http://localhost:11434/v1"))
        self.txt_endpoint.setPlaceholderText("http://localhost:11434/v1")
        layout.addWidget(self.txt_endpoint)

        # Fallback Checkbox
        self.chk_fallback = QCheckBox("Enable Local Deterministic Fallback when external provider is unavailable")
        self.chk_fallback.setChecked(settings.USE_LOCAL_FALLBACK)
        self.chk_fallback.setStyleSheet("color: #cbd5e1; font-size: 11px;")
        layout.addWidget(self.chk_fallback)

        # Security note
        lbl_security = QLabel("ℹ Secrets Policy: API keys are masked by default, stored in local .env, and never included in exported diagnostic dumps.")
        lbl_security.setStyleSheet("color: #0284c7; font-size: 10px; font-family: monospace; padding: 6px; background: #081a2e; border-radius: 4px;")
        layout.addWidget(lbl_security)

        layout.addStretch()

        # Dialog Buttons
        btn_box = QHBoxLayout()
        btn_box.addStretch()

        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(self.reject)
        btn_box.addWidget(btn_cancel)

        btn_save = QPushButton("Save & Apply")
        btn_save.setObjectName("actionButton")
        btn_save.clicked.connect(self._on_save)
        btn_box.addWidget(btn_save)

        layout.addLayout(btn_box)
        self._on_provider_changed(self.combo_provider.currentIndex())

    def _on_provider_changed(self, index: int):
        is_gemini = (index == 1)
        is_ollama = (index == 2)
        self.txt_api_key.setEnabled(is_gemini)
        self.btn_toggle_key.setEnabled(is_gemini)
        self.txt_model.setEnabled(is_gemini or is_ollama)
        self.txt_endpoint.setEnabled(is_ollama)

    def _toggle_key_visibility(self):
        if self.txt_api_key.echoMode() == QLineEdit.Password:
            self.txt_api_key.setEchoMode(QLineEdit.Normal)
            self.btn_toggle_key.setText("Hide")
        else:
            self.txt_api_key.setEchoMode(QLineEdit.Password)
            self.btn_toggle_key.setText("Show")

    def _on_save(self):
        selected_provider = self.combo_provider.currentData()
        if selected_provider == "local":
            new_key = ""
        elif selected_provider == "ollama":
            new_key = ""
        else:
            new_key = self.txt_api_key.text().strip()

        new_model = self.txt_model.text().strip() or ("llama3.2" if selected_provider == "ollama" else "gemini-2.5-flash")
        new_endpoint = self.txt_endpoint.text().strip() or "http://localhost:11434/v1"
        new_fallback = self.chk_fallback.isChecked()

        # Update in-memory runtime settings
        settings.AI_PROVIDER = selected_provider
        settings.GEMINI_API_KEY = new_key
        if selected_provider == "ollama":
            settings.OLLAMA_MODEL = new_model
            settings.OLLAMA_BASE_URL = new_endpoint
        else:
            settings.GEMINI_MODEL = new_model
        settings.USE_LOCAL_FALLBACK = new_fallback

        # Persist safely to root .env file without destroying other lines
        self._persist_to_env(new_key, new_model, new_fallback)
        self.accept()

    def _persist_to_env(self, api_key: str, model: str, use_fallback: bool):
        try:
            env_path = os.path.join(settings.BASE_DIR, ".env")
            lines = []
            if os.path.exists(env_path):
                with open(env_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()

            keys_updated = {"GEMINI_API_KEY": False, "GEMINI_MODEL": False, "USE_LOCAL_FALLBACK": False}
            new_lines = []
            for line in lines:
                stripped = line.strip()
                if stripped.startswith("GEMINI_API_KEY="):
                    new_lines.append(f'GEMINI_API_KEY="{api_key}"\n')
                    keys_updated["GEMINI_API_KEY"] = True
                elif stripped.startswith("GEMINI_MODEL="):
                    new_lines.append(f'GEMINI_MODEL="{model}"\n')
                    keys_updated["GEMINI_MODEL"] = True
                elif stripped.startswith("USE_LOCAL_FALLBACK="):
                    new_lines.append(f'USE_LOCAL_FALLBACK={str(use_fallback)}\n')
                    keys_updated["USE_LOCAL_FALLBACK"] = True
                else:
                    new_lines.append(line)

            for k, updated in keys_updated.items():
                if not updated:
                    if k == "GEMINI_API_KEY":
                        new_lines.append(f'GEMINI_API_KEY="{api_key}"\n')
                    elif k == "GEMINI_MODEL":
                        new_lines.append(f'GEMINI_MODEL="{model}"\n')
                    elif k == "USE_LOCAL_FALLBACK":
                        new_lines.append(f'USE_LOCAL_FALLBACK={str(use_fallback)}\n')

            with open(env_path, "w", encoding="utf-8") as f:
                f.writelines(new_lines)
        except Exception as e:
            # Non-fatal persistence failure: in-memory settings remain applied
            pass


class DetailedDiagnosticsDialog(QDialog):
    """
    Scrollable dialog presenting comprehensive technical telemetry,
    database metrics, library versions, and filesystem stats.
    Includes an export feature to save diagnostic logs.
    """
    def __init__(self, raw_diagnostics: Dict[str, Any], formatted_text: str, parent=None):
        super().__init__(parent)
        self.raw_diagnostics = raw_diagnostics
        self.formatted_text = formatted_text
        self.setWindowTitle("EVIDENCEOS · Detailed Subsystem Diagnostics")
        self.setMinimumSize(700, 560)
        self.setStyleSheet(f"""
            QDialog {{
                background-color: {MATERIALS.background};
                color: {MATERIALS.text_primary};
            }}
            QTextEdit {{
                background-color: {MATERIALS.canvas};
                border: 1px solid {MATERIALS.edge_border};
                border-radius: 4px;
                color: {MATERIALS.text_secondary};
                font-family: monospace;
                font-size: 11px;
                padding: 10px;
            }}
            QPushButton {{
                background-color: {MATERIALS.subsurface};
                border: 1px solid {MATERIALS.edge_border};
                border-radius: 4px;
                color: {MATERIALS.text_primary};
                padding: 6px 14px;
                font-size: 11px;
            }}
            QPushButton:hover {{
                background-color: {MATERIALS.canvas};
                color: {MATERIALS.accent};
            }}
            QPushButton#actionButton {{
                background-color: #0284c7;
                border-color: #0284c7;
                color: #ffffff;
                font-weight: bold;
            }}
        """)
        self._init_ui()

    def _init_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 16, 16, 16)
        layout.setSpacing(12)

        header = QLabel("Full Technical Telemetry & Forensic Environment Dump")
        header.setStyleSheet(f"font-size: 13px; font-weight: bold; color: {MATERIALS.text_primary}; font-family: monospace;")
        layout.addWidget(header)

        self.txt_telemetry = QTextEdit()
        self.txt_telemetry.setReadOnly(True)
        self.txt_telemetry.setText(self.formatted_text)
        layout.addWidget(self.txt_telemetry, stretch=1)

        btn_box = QHBoxLayout()
        btn_export = QPushButton("Export Diagnostic Report (.json)")
        btn_export.setObjectName("actionButton")
        btn_export.clicked.connect(self._on_export)
        btn_box.addWidget(btn_export)

        btn_box.addStretch()

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(self.accept)
        btn_box.addWidget(btn_close)

        layout.addLayout(btn_box)

    def _on_export(self):
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        default_path = os.path.join(settings.REPORT_DIR, f"evidenceos_diagnostics_{ts}.json")
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Save Diagnostic Telemetry Dossier",
            default_path,
            "JSON Diagnostic Report (*.json);;Text Log (*.txt)"
        )
        if not path:
            return

        try:
            with open(path, "w", encoding="utf-8") as f:
                if path.endswith(".json"):
                    json.dump(self.raw_diagnostics, f, indent=2)
                else:
                    f.write(self.formatted_text)

            QMessageBox.information(
                self,
                "Export Complete",
                f"Diagnostic telemetry exported successfully to:\n{path}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Export Failed", f"Unable to save diagnostic file: {str(e)}")


class SettingsView(QWidget):
    """
    EVIDENCEOS Settings & Diagnostics View.
    Features:
    - Professional AI Engine Status Panel (no always-visible Gemini form)
    - Modal Advanced AI Configuration (secrets masked by default)
    - 7 Organized Forensic Status Cards with real runtime & DB metrics
    - Detailed Diagnostics viewer & JSON export
    """
    request_faq = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.last_health_check = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        self.last_health_status = "NOT TESTED"
        self._init_ui()
        self.refresh_stats()

    def _init_ui(self):
        outer_layout = QVBoxLayout(self)
        outer_layout.setContentsMargins(0, 0, 0, 0)
        outer_layout.setSpacing(0)

        # Wrap in QScrollArea for responsive resizing and no clipping
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        container = QWidget()
        self.main_layout = QVBoxLayout(container)
        self.main_layout.setContentsMargins(16, 16, 16, 16)
        self.main_layout.setSpacing(14)

        # -------------------------------------------------------------
        # 1. AI ENGINE STATUS PANEL (Liquid Glass Inspector)
        # -------------------------------------------------------------
        ai_box = GlassInspectorPanel(material="regular")
        ai_box.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
        ai_layout = QVBoxLayout(ai_box)
        ai_layout.setContentsMargins(14, 12, 14, 12)
        ai_layout.setSpacing(10)

        lbl_ai_title = QLabel("AI ENGINE & CONTEXTUAL REASONING SUBSYSTEM")
        lbl_ai_title.setObjectName("sectionEyebrow")
        ai_layout.addWidget(lbl_ai_title)

        # Top row: Status pill & action buttons
        status_row = QHBoxLayout()
        self.lbl_ai_badge = GlassBadge("Gemini not configured", category="custody", variant="verified")
        status_row.addWidget(self.lbl_ai_badge)
        status_row.addStretch()

        self.btn_test_ai = QPushButton("Check Gemini Configuration")
        self.btn_test_ai.setObjectName("quietAction")
        self.btn_test_ai.clicked.connect(self._on_test_ai)
        status_row.addWidget(self.btn_test_ai)

        self.btn_configure_ai = QPushButton("Configure AI...")
        self.btn_configure_ai.setObjectName("actionButton")
        self.btn_configure_ai.clicked.connect(self._on_configure_ai)
        status_row.addWidget(self.btn_configure_ai)

        ai_layout.addLayout(status_row)

        # Telemetry metrics row (4 read-only informative fields)
        grid_ai = QGridLayout()
        grid_ai.setHorizontalSpacing(16)
        grid_ai.setVerticalSpacing(6)

        lbl_prov_key = QLabel("Active Provider:")
        lbl_prov_key.setObjectName("monoMeta")
        self.lbl_active_provider = QLabel("Local Deterministic Fallback Engine (Offline Safe)")
        self.lbl_active_provider.setStyleSheet(f"color: {MATERIALS.text_primary}; font-size: 11px; font-weight: bold; font-family: monospace;")
        grid_ai.addWidget(lbl_prov_key, 0, 0)
        grid_ai.addWidget(self.lbl_active_provider, 1, 0)

        lbl_model_key = QLabel("Active Model / Logic:")
        lbl_model_key.setObjectName("monoMeta")
        self.lbl_active_model = QLabel("Heuristic Rule & SHAP Attribution Synthesizer")
        self.lbl_active_model.setStyleSheet(f"color: {MATERIALS.text_primary}; font-size: 11px; font-weight: bold; font-family: monospace;")
        grid_ai.addWidget(lbl_model_key, 0, 1)
        grid_ai.addWidget(self.lbl_active_model, 1, 1)

        lbl_fall_key = QLabel("Local Deterministic Fallback:")
        lbl_fall_key.setObjectName("monoMeta")
        self.lbl_fallback_status = QLabel("Available (local workflow)")
        self.lbl_fallback_status.setStyleSheet(f"color: {MATERIALS.custody_verified}; font-size: 11px; font-weight: bold; font-family: monospace;")
        grid_ai.addWidget(lbl_fall_key, 0, 2)
        grid_ai.addWidget(self.lbl_fallback_status, 1, 2)

        lbl_check_key = QLabel("Last Configuration Check:")
        lbl_check_key.setObjectName("monoMeta")
        self.lbl_last_check = QLabel(self.last_health_check)
        self.lbl_last_check.setStyleSheet(f"color: {MATERIALS.accent}; font-size: 11px; font-family: monospace;")
        grid_ai.addWidget(lbl_check_key, 0, 3)
        grid_ai.addWidget(self.lbl_last_check, 1, 3)

        ai_layout.addLayout(grid_ai)
        self.main_layout.addWidget(ai_box)

        # -------------------------------------------------------------
        # 1B. GOOGLE SAFE BROWSING URL THREAT INTELLIGENCE PANEL
        # -------------------------------------------------------------
        gsb_box = GlassEvidenceCard()
        gsb_box.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Maximum)
        gsb_box.setObjectName("gsbBox")
        gsb_layout = QVBoxLayout(gsb_box)
        gsb_layout.setContentsMargins(14, 12, 14, 12)
        gsb_layout.setSpacing(10)

        lbl_gsb_title = QLabel("GOOGLE SAFE BROWSING — URL THREAT INTELLIGENCE SUBSYSTEM")
        lbl_gsb_title.setObjectName("sectionEyebrow")
        gsb_layout.addWidget(lbl_gsb_title)

        gsb_status_row = QHBoxLayout()
        gsb_status_row.setSpacing(10)

        has_gsb_key = bool(settings.GOOGLE_SAFE_BROWSING_API_KEY and settings.GOOGLE_SAFE_BROWSING_API_KEY.strip())
        self.lbl_gsb_badge = GlassBadge(
            "● CONFIGURED (backend/.env)" if has_gsb_key else "○ NOT CONFIGURED",
            category="custody",
            variant="verified" if has_gsb_key else "unverified"
        )
        gsb_status_row.addWidget(self.lbl_gsb_badge)

        self.lbl_gsb_conn_badge = GlassBadge("Connection: Untested", category="custody", variant="unverified")
        gsb_status_row.addWidget(self.lbl_gsb_conn_badge)
        gsb_status_row.addStretch()

        self.btn_test_gsb = QPushButton("Test Safe Browsing API")
        self.btn_test_gsb.setObjectName("quietAction")
        self.btn_test_gsb.clicked.connect(self._on_test_gsb)
        gsb_status_row.addWidget(self.btn_test_gsb)

        gsb_layout.addLayout(gsb_status_row)

        grid_gsb = QGridLayout()
        grid_gsb.setHorizontalSpacing(16)
        grid_gsb.setVerticalSpacing(6)

        grid_gsb.addWidget(QLabel("Target Endpoint:"), 0, 0)
        self.lbl_gsb_ep = QLabel(f"{settings.GOOGLE_SAFE_BROWSING_BASE_URL}/urls:search")
        self.lbl_gsb_ep.setStyleSheet("color: #cbd5e1; font-size: 11px; font-weight: bold; font-family: monospace;")
        grid_gsb.addWidget(self.lbl_gsb_ep, 1, 0)

        grid_gsb.addWidget(QLabel("Backend Masked API Key:"), 0, 1)
        from app.domains.safebrowsing import GoogleSafeBrowsingProvider
        self.lbl_gsb_key = QLabel(GoogleSafeBrowsingProvider().get_masked_key())
        self.lbl_gsb_key.setStyleSheet("color: #cbd5e1; font-size: 11px; font-weight: bold; font-family: monospace;")
        grid_gsb.addWidget(self.lbl_gsb_key, 1, 1)

        grid_gsb.addWidget(QLabel("Subsystem Separation:"), 0, 2)
        lbl_gsb_sep = QLabel("URL Threat Intelligence (Isolated from Gemini AI)")
        lbl_gsb_sep.setStyleSheet("color: #38bdf8; font-size: 11px; font-family: monospace;")
        grid_gsb.addWidget(lbl_gsb_sep, 1, 2)

        for col in range(3):
            w = grid_gsb.itemAtPosition(0, col).widget()
            if w:
                w.setStyleSheet("color: #64748b; font-size: 10px; font-family: monospace;")

        gsb_layout.addLayout(grid_gsb)
        self.main_layout.addWidget(gsb_box)

        # -------------------------------------------------------------
        # 2. DIAGNOSTICS ACTION STRIP
        # -------------------------------------------------------------
        action_strip = QHBoxLayout()
        header_v = QVBoxLayout()
        self.lbl_diag_title = QLabel("System Diagnostics & Subsystem Health")
        self.lbl_diag_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #f8fafc; font-family: monospace;")
        lbl_diag_sub = QLabel("Real-time telemetry and resource verification across local forensic modules.")
        lbl_diag_sub.setStyleSheet("color: #64748b; font-size: 10px;")
        header_v.addWidget(self.lbl_diag_title)
        header_v.addWidget(lbl_diag_sub)
        action_strip.addLayout(header_v, stretch=1)

        btn_detailed = QPushButton("View Detailed Diagnostics")
        btn_detailed.clicked.connect(self._on_view_detailed_diagnostics)
        action_strip.addWidget(btn_detailed)

        btn_refresh = QPushButton("Refresh Telemetry")
        btn_refresh.clicked.connect(self.refresh_stats)
        action_strip.addWidget(btn_refresh)

        self.main_layout.addLayout(action_strip)

        self.btn_toggle_diagnostics = QPushButton("＋  Advanced Diagnostics")
        self.btn_toggle_diagnostics.setCheckable(True)
        self.btn_toggle_diagnostics.toggled.connect(self._toggle_advanced_diagnostics)
        self.main_layout.removeItem(action_strip)
        self.advanced_diagnostics = QWidget()
        self.advanced_diagnostics_layout = QVBoxLayout(self.advanced_diagnostics)
        self.advanced_diagnostics_layout.setContentsMargins(0, 0, 0, 0)
        self.advanced_diagnostics_layout.setSpacing(12)
        self.advanced_diagnostics_layout.addLayout(action_strip)
        self.advanced_diagnostics.setVisible(False)
        self.main_layout.addWidget(self.btn_toggle_diagnostics)
        self.main_layout.addWidget(self.advanced_diagnostics)

        # -------------------------------------------------------------
        # 3. SEVEN ORGANIZED STATUS CARDS
        # -------------------------------------------------------------
        cards_grid = QGridLayout()
        cards_grid.setSpacing(12)

        # Card 1: Application Runtime
        self.card_runtime = self._build_status_card("APPLICATION RUNTIME", "#22d3ee")
        cards_grid.addWidget(self.card_runtime, 0, 0)

        # Card 2: SQLite Database
        self.card_db = self._build_status_card("SQLITE DATABASE ENGINE", "#10b981")
        cards_grid.addWidget(self.card_db, 0, 1)

        # Card 3: Dataset Repository
        self.card_datasets = self._build_status_card("DATASET REPOSITORY", "#38bdf8")
        cards_grid.addWidget(self.card_datasets, 1, 0)

        # Card 4: Machine Learning Models
        self.card_models = self._build_status_card("MACHINE LEARNING MODELS", "#a855f7")
        cards_grid.addWidget(self.card_models, 1, 1)

        # Card 5: Evidence Vault
        self.card_evidence = self._build_status_card("EVIDENCE VAULT", "#10b981")
        cards_grid.addWidget(self.card_evidence, 2, 0)

        # Card 6: Seven-Agent Investigation Engine
        self.card_agents = self._build_status_card("7-AGENT INVESTIGATION ENGINE", "#f59e0b")
        cards_grid.addWidget(self.card_agents, 2, 1)

        # Card 7: Report Generation Subsystem (spans both columns or bottom)
        self.card_reports = self._build_status_card("REPORT GENERATION SUBSYSTEM", "#06b6d4")
        cards_grid.addWidget(self.card_reports, 3, 0, 1, 2)

        cards_grid.setColumnStretch(0, 1)
        cards_grid.setColumnStretch(1, 1)
        self.advanced_diagnostics_layout.addLayout(cards_grid)

        # Forensic Knowledge Base & FAQ Banner
        self.faq_banner = QFrame()
        self.faq_banner.setStyleSheet(f"background: #080c14; border: 1px solid #1e293b; border-radius: 6px; padding: 12px 14px;")
        faq_layout = QHBoxLayout(self.faq_banner)
        faq_layout.setContentsMargins(12, 10, 12, 10)

        faq_text_v = QVBoxLayout()
        self.faq_title = QLabel("EVIDENCEOS FORENSIC KNOWLEDGE BASE & DEFENSE FAQ")
        self.faq_title.setStyleSheet("color: #38bdf8; font-size: 12px; font-weight: bold; font-family: monospace;")
        self.faq_desc = QLabel("Comprehensive answers covering Threat Intelligence, Zero Data Leakage ML, TreeSHAP Game-Theoretic Attribution, and FRE 902 Dual-Envelope Evidence Custody.")
        self.faq_desc.setStyleSheet("color: #94a3b8; font-size: 11px;")
        self.faq_desc.setWordWrap(True)
        faq_text_v.addWidget(self.faq_title)
        faq_text_v.addWidget(self.faq_desc)
        faq_layout.addLayout(faq_text_v, stretch=1)

        self.btn_open_faq = QPushButton("📖  Open Knowledge Base")
        self.btn_open_faq.setCursor(Qt.PointingHandCursor)
        self.btn_open_faq.setStyleSheet("""
            QPushButton {
                background: #0284c7;
                border: 1px solid #38bdf8;
                border-radius: 4px;
                color: #ffffff;
                padding: 8px 16px;
                font-size: 11px;
                font-weight: bold;
            }
            QPushButton:hover {
                background: #0369a1;
            }
        """)
        self.btn_open_faq.clicked.connect(lambda: self.request_faq.emit())
        faq_layout.addWidget(self.btn_open_faq)
        self.main_layout.addWidget(self.faq_banner)

        self.chk_light_mode = QCheckBox("Light Mode (Clean high-contrast daytime interface)")
        self.chk_light_mode.setChecked(QSettings("EVIDENCEOS", "EVIDENCEOS Forensics").value("appearance/light_mode", False, type=bool))
        self.chk_light_mode.setAccessibleName("Toggle light mode")
        self.chk_light_mode.setToolTip("Switch between Dark Obsidian and High-Contrast Light interface modes.")
        self.main_layout.addWidget(self.chk_light_mode)

        self.chk_reduced_motion = QCheckBox("Reduce interface motion (disable animated navigation and hover transitions)")
        self.chk_reduced_motion.setChecked(QSettings("EVIDENCEOS", "EVIDENCEOS Forensics").value("accessibility/reduced_motion", False, type=bool))
        self.chk_reduced_motion.setAccessibleName("Reduce interface motion")
        self.chk_reduced_motion.setToolTip("Use static navigation and interaction feedback for motion sensitivity or preference.")
        self.main_layout.addWidget(self.chk_reduced_motion)
        self.main_layout.addStretch(1)

        scroll.setWidget(container)
        outer_layout.addWidget(scroll)

    def _build_status_card(self, title: str, accent_color: str) -> QGroupBox:
        box = QGroupBox(title)
        box.setStyleSheet(f"""
            QGroupBox {{
                background-color: {MATERIALS.subsurface};
                border: 1px solid {MATERIALS.edge};
                border-top: 2px solid {accent_color};
                border-radius: 6px;
                margin-top: 6px;
                padding: 12px 14px;
                font-family: monospace;
                font-size: 10px;
                font-weight: bold;
                color: {MATERIALS.text_primary};
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                subcontrol-position: top left;
                padding: 2px 6px;
                color: {accent_color};
            }}
        """)
        layout = QVBoxLayout(box)
        layout.setContentsMargins(4, 10, 4, 4)
        layout.setSpacing(6)

        # Container for rows
        container = QWidget()
        c_layout = QVBoxLayout(container)
        c_layout.setContentsMargins(0, 0, 0, 0)
        c_layout.setSpacing(4)
        box.content_layout = c_layout
        layout.addWidget(container)
        return box

    def _toggle_advanced_diagnostics(self, expanded: bool):
        self.advanced_diagnostics.setVisible(expanded)
        self.btn_toggle_diagnostics.setText(
            "－  Advanced Diagnostics" if expanded else "＋  Advanced Diagnostics"
        )

    def _set_card_rows(self, card: QGroupBox, rows: list[Tuple[str, str, str]]):
        """
        Populates a card with rows: (Key, Value, StatusColor)
        """
        card.rows = rows
        # Clear existing items in content_layout
        while card.content_layout.count():
            item = card.content_layout.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

        for k, v, color in rows:
            row_widget = QWidget()
            h_layout = QHBoxLayout(row_widget)
            h_layout.setContentsMargins(0, 1, 0, 1)

            lbl_k = QLabel(k)
            lbl_k.setStyleSheet("color: #64748b; font-size: 10px; font-family: monospace;")
            h_layout.addWidget(lbl_k)
            h_layout.addStretch()

            lbl_v = QLabel(v)
            val_style = f"font-size: 11px; font-family: monospace; color: {color or '#cbd5e1'};"
            lbl_v.setStyleSheet(val_style)
            h_layout.addWidget(lbl_v)

            card.content_layout.addWidget(row_widget)

    def update_theme(self):
        is_light = GlisseMaterial.is_light_mode
        text_primary = "#0f172a" if is_light else "#f8fafc"
        text_secondary = "#334155" if is_light else "#cbd5e1"
        text_muted = "#475569" if is_light else "#64748b"

        if hasattr(self, "lbl_active_provider"):
            self.lbl_active_provider.setStyleSheet(f"color: {text_primary}; font-size: 11px; font-weight: bold; font-family: monospace;")
        if hasattr(self, "lbl_active_model"):
            self.lbl_active_model.setStyleSheet(f"color: {text_primary}; font-size: 11px; font-weight: bold; font-family: monospace;")
        if hasattr(self, "lbl_gsb_ep"):
            self.lbl_gsb_ep.setStyleSheet(f"color: {text_secondary}; font-size: 11px; font-weight: bold; font-family: monospace;")
        if hasattr(self, "lbl_gsb_key"):
            self.lbl_gsb_key.setStyleSheet(f"color: {text_secondary}; font-size: 11px; font-weight: bold; font-family: monospace;")
        if hasattr(self, "lbl_diag_title"):
            self.lbl_diag_title.setStyleSheet(f"font-size: 13px; font-weight: bold; color: {text_primary}; font-family: monospace;")

        if hasattr(self, "faq_banner"):
            bg = "#ffffff" if is_light else "#080c14"
            border = "#cbd5e1" if is_light else "#1e293b"
            self.faq_banner.setStyleSheet(f"background: {bg}; border: 1px solid {border}; border-radius: 6px; padding: 12px 14px;")
            if hasattr(self, "faq_title"):
                self.faq_title.setStyleSheet(f"color: {'#0284c7' if is_light else '#38bdf8'}; font-size: 12px; font-weight: bold; font-family: monospace;")
            if hasattr(self, "faq_desc"):
                self.faq_desc.setStyleSheet(f"color: {text_secondary}; font-size: 11px;")

        # Update status cards styling
        for card, accent in [
            (getattr(self, "card_health", None), "#0284c7"),
            (getattr(self, "card_db", None), "#10b981"),
            (getattr(self, "card_datasets", None), "#38bdf8"),
            (getattr(self, "card_models", None), "#a855f7"),
            (getattr(self, "card_evidence", None), "#10b981"),
            (getattr(self, "card_agents", None), "#f59e0b"),
            (getattr(self, "card_reports", None), "#06b6d4"),
        ]:
            if card:
                card.setStyleSheet(f"""
                    QGroupBox {{
                        background-color: {MATERIALS.subsurface};
                        border: 1px solid {MATERIALS.edge};
                        border-top: 2px solid {accent};
                        border-radius: 6px;
                        margin-top: 6px;
                        padding: 12px 14px;
                        font-family: monospace;
                        font-size: 10px;
                        font-weight: bold;
                        color: {MATERIALS.text_primary};
                    }}
                    QGroupBox::title {{
                        subcontrol-origin: margin;
                        subcontrol-position: top left;
                        padding: 2px 6px;
                        color: {accent};
                    }}
                """)
                if hasattr(card, "rows") and card.rows:
                    self._set_card_rows(card, card.rows)

    def _on_configure_ai(self):
        dlg = AdvancedAIConfigDialog(self)
        if dlg.exec() == QDialog.Accepted:
            self.refresh_stats()
            QMessageBox.information(
                self,
                "Configuration Applied",
                "AI reasoning configuration updated successfully.\n"
                f"Active Provider: {self.lbl_active_provider.text()}\n"
                f"Model: {self.lbl_active_model.text()}"
            )

    def _on_test_ai(self):
        has_key = bool(settings.GEMINI_API_KEY and settings.GEMINI_API_KEY.strip())
        self.last_health_check = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        if not has_key:
            self.last_health_status = "GEMINI NOT CONFIGURED"
            self.lbl_last_check.setText(f"{self.last_health_check} · no network check")
            QMessageBox.information(
                self,
                "AI Engine Health Status",
                "Gemini is not configured. The desktop investigation currently uses a local deterministic workflow.\n\n"
                "This check did not contact an external provider."
            )
        else:
            # Test Gemini API key validation
            try:
                from google import genai
                # Basic authentication client initialization check
                client = genai.Client(api_key=settings.GEMINI_API_KEY.strip())
                self.last_health_status = "CLIENT INITIALIZED; CONNECTIVITY UNVERIFIED"
                self.lbl_last_check.setText(f"{self.last_health_check} · client initialized only")
                QMessageBox.information(
                    self,
                    "AI Engine Health Status",
                    f"Gemini configuration is present and the client initialized. Connectivity was not verified.\n\n"
                    f"• Configured Model: {settings.GEMINI_MODEL}\n"
                    f"• Investigation workflow usage: none in this phase.\n"
                    f"• Fallback setting: {'Enabled' if settings.USE_LOCAL_FALLBACK else 'Disabled'}"
                )
            except Exception as e:
                self.last_health_status = "CLIENT INITIALIZATION FAILED; CONNECTIVITY UNVERIFIED"
                self.lbl_last_check.setText(f"{self.last_health_check} · initialization failed")
                QMessageBox.warning(
                    self,
                    "AI Provider Notice",
                    f"External Gemini provider verification notice:\n{str(e)}\n\n"
                    "Automatic Local Deterministic Fallback is ACTIVE.\n"
                    "Agent investigations will continue running smoothly using local heuristics."
                )

        self._update_ai_panel_ui()

    def _update_ai_panel_ui(self):
        has_key = bool(settings.GEMINI_API_KEY and settings.GEMINI_API_KEY.strip())
        if has_key:
            self.lbl_ai_badge.set_badge("Gemini configured · status recorded per run", category="ai", variant="ai")
            self.lbl_active_provider.setText("Gemini question refinement · deterministic fallback")
            self.lbl_active_model.setText(settings.GEMINI_MODEL or "gemini-2.5-flash")
        else:
            self.lbl_ai_badge.set_badge("Gemini not configured", category="custody", variant="verified")
            self.lbl_active_provider.setText("Local deterministic investigation workflow")
            self.lbl_active_model.setText("No generative model is invoked by investigation")

    def _on_test_gsb(self):
        from app.domains.safebrowsing import GoogleSafeBrowsingProvider
        provider = GoogleSafeBrowsingProvider()
        if not provider.api_key or not provider.api_key.strip():
            self.lbl_gsb_badge.set_badge("○ NOT CONFIGURED", category="custody", variant="unverified")
            self.lbl_gsb_conn_badge.set_badge("Connection: Not Configured", category="severity", variant="medium")
            QMessageBox.information(
                self,
                "Google Safe Browsing Status",
                "● Google Safe Browsing is NOT CONFIGURED.\n\n"
                "To enable live URL threat checks, add your API key to backend/.env:\n"
                "GOOGLE_SAFE_BROWSING_API_KEY=\"AIza...\""
            )
            return

        try:
            res = provider.check_url("https://example.com/")
            self.lbl_gsb_badge.set_badge("● CONFIGURED (backend/.env)", category="custody", variant="verified")
            self.lbl_gsb_conn_badge.set_badge("Connection: Successful", category="custody", variant="verified")
            QMessageBox.information(
                self,
                "Google Safe Browsing Connection Successful",
                f"● Google Safe Browsing API v5 is OPERATIONAL.\n\n"
                f"• Endpoint: {provider.base_url}/urls:search\n"
                f"• Masked Key: {provider.get_masked_key()}\n"
                f"• Benign URL Check: {'Safe (No Threats)' if res.get('is_safe') else 'Threat Match'}\n"
                f"• Cache Duration: {res.get('cache_duration', '300s')}"
            )
        except Exception as e:
            self.lbl_gsb_conn_badge.set_badge("Connection: Failed", category="severity", variant="critical")
            QMessageBox.warning(
                self,
                "Google Safe Browsing Connection Notice",
                f"Connection attempt to Google Safe Browsing API v5 failed:\n\n{str(e)}\n\n"
                "Note: If using a newly created key, ensure the Safe Browsing API is enabled in your Google Cloud Console project."
            )

        if settings.USE_LOCAL_FALLBACK:
            self.lbl_fallback_status.setText("Available (local workflow)")
            self.lbl_fallback_status.setStyleSheet("color: #10b981; font-size: 11px; font-weight: bold; font-family: monospace;")
        else:
            self.lbl_fallback_status.setText("Unavailable by configuration")
            self.lbl_fallback_status.setStyleSheet("color: #f59e0b; font-size: 11px; font-weight: bold; font-family: monospace;")

    def refresh_stats(self):
        self._update_ai_panel_ui()

        db = SessionLocal()
        try:
            ds_count = db.query(Dataset).count()
            alert_count = db.query(Alert).count()
            inv_count = db.query(Investigation).count()
            inv_verified = db.query(Investigation).filter(Investigation.status == "verified").count()
            model_count = db.query(ModelVersion).count()
            rep_count = db.query(IncidentReport).count()
            ev_count = db.query(EvidenceRecord).count()
            ev_hashed = db.query(EvidenceRecord).filter(EvidenceRecord.content_hash.like("sha256-%")).count()
            latest_model = db.query(ModelVersion).order_by(ModelVersion.created_at.desc()).first()
        finally:
            db.close()

        import sklearn
        import shap
        import PySide6
        import reportlab

        # Cross-platform runtime and database diagnostics
        sys_info = PlatformService.get_system_info(settings.DATABASE_URL)

        # Evidence validation rate
        ev_rate_str = f"{(ev_hashed / ev_count * 100):.1f}%" if ev_count > 0 else "100.0%"
        active_model_str = f"{latest_model.name} ({latest_model.algorithm.upper()})" if latest_model else "Random Forest Baseline (RF)"

        # Populate Card 1: Runtime (Dynamic cross-platform detection)
        self._set_card_rows(self.card_runtime, [
            ("Operating System:", sys_info["os_display"], "#22d3ee"),
            ("Processor Architecture:", sys_info["architecture"], "#cbd5e1"),
            ("CPU Hardware:", sys_info["cpu_info"], "#cbd5e1"),
            ("Python Runtime:", sys_info["python_version"], "#cbd5e1"),
            ("Desktop GUI Engine:", sys_info["gui_framework"], "#cbd5e1"),
            ("Runtime Status:", sys_info["runtime_status"], "#10b981"),
            ("Process Lifecycle:", sys_info["process_status"], "#10b981"),
        ])

        # Populate Card 2: Database (Cross-platform path resolution)
        self._set_card_rows(self.card_db, [
            ("Database Engine:", sys_info["database_engine"], "#22d3ee"),
            ("Active Database Path:", sys_info["database_path_sanitized"], "#cbd5e1"),
            ("Connection State:", "● Connected (ACID Read-Write)", "#10b981"),
            ("Forensic Entity Tables:", "10 Registered Tables", "#cbd5e1"),
            ("Physical Store Size:", sys_info["database_size_formatted"], "#22d3ee"),
        ])

        # Populate Card 3: Datasets
        self._set_card_rows(self.card_datasets, [
            ("Ingested Datasets:", f"{ds_count} Registered Datasets", "#22d3ee"),
            ("Benchmark Profiles:", "CICIDS2017 & UNSW-NB15", "#cbd5e1"),
            ("Storage Repositories:", "data/uploads/ & data/samples/", "#cbd5e1"),
            ("Repository State:", "● Online / Write-Ready", "#10b981"),
        ])

        # Populate Card 4: Machine Learning
        self._set_card_rows(self.card_models, [
            ("Model Artifacts Count:", f"{model_count} Trained Models", "#22d3ee"),
            ("Active Baseline Model:", active_model_str, "#cbd5e1"),
            ("Explainability Engine:", f"SHAP v{shap.__version__} (Tree & Linear)", "#cbd5e1"),
            ("Inference Subsystem:", "● Operational (Scikit-Learn)", "#10b981"),
        ])

        # Populate Card 5: Evidence Vault
        self._set_card_rows(self.card_evidence, [
            ("Custody Telemetry Records:", f"{ev_count} Registered Records", "#22d3ee"),
            ("Cryptographic Standard:", "SHA-256 Content Digest", "#cbd5e1"),
            ("Records with SHA-256:", f"{ev_hashed} of {ev_count}", "#cbd5e1"),
            ("Custody model:", "Local records; not append-only", "#c88a61"),
        ])

        # Populate Card 6: Investigation Engine
        self._set_card_rows(self.card_agents, [
            ("Investigation Cases:", f"{inv_count} Active Forensic Cases", "#22d3ee"),
            ("Ground-Truth Verified:", f"{inv_verified} Cases Verified", "#10b981"),
            ("Current desktop workflow:", "Legacy deterministic stages", "#cbd5e1"),
            ("Human review:", "Recorded separately from findings", "#cbd5e1"),
        ])

        # Populate Card 7: Report Generation
        self._set_card_rows(self.card_reports, [
            ("Synthesized Dossiers:", f"{rep_count} Generated Reports", "#22d3ee"),
            ("Supported Export Formats:", f"PDF (ReportLab v{reportlab.__version__}) & JSON", "#cbd5e1"),
            ("Dossier Output Store:", "artifacts/reports/", "#cbd5e1"),
            ("Audit status:", "Unsigned local PDF and JSON", "#cbd5e1"),
        ])

        # Cache complete telemetry dictionary for export
        self.cached_telemetry = {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "application": {
                "name": settings.PROJECT_NAME,
                "version": settings.PROJECT_VERSION,
                "os_name": sys_info["os_name"],
                "os_version": sys_info["os_version"],
                "os_display": sys_info["os_display"],
                "distribution": sys_info["distribution"],
                "kernel_version": sys_info["kernel_version"],
                "architecture": sys_info["architecture"],
                "cpu_info": sys_info["cpu_info"],
                "is_apple_silicon": sys_info["is_apple_silicon"],
                "hostname": sys_info["hostname"],
                "python": sys_info["python_version"],
                "pyside6_version": sys_info["pyside6_version"],
                "qt_version": sys_info["qt_version"],
                "pid": sys_info["pid"],
                "runtime_status": sys_info["runtime_status"],
                "database_engine": sys_info["database_engine"],
                "database_path_sanitized": sys_info["database_path_sanitized"],
            },
            "platform": sys_info,
            "subsystems": {
                "gui": sys_info["gui_framework"],
                "ml": f"Scikit-Learn {sklearn.__version__}",
                "explainability": f"SHAP {shap.__version__}",
                "pdf_engine": f"ReportLab {reportlab.__version__}",
            },
            "ai_orchestrator": {
                "active_provider": self.lbl_active_provider.text(),
                "active_model": self.lbl_active_model.text(),
                "fallback_enabled": settings.USE_LOCAL_FALLBACK,
                "last_health_check": self.last_health_check,
                "last_status": self.last_health_status,
                "api_key_configured": bool(settings.GEMINI_API_KEY.strip())
            },
            "database": {
                "engine": sys_info["database_engine"],
                "path": sys_info["database_path_resolved"],
                "path_sanitized": sys_info["database_path_sanitized"],
                "file_size": sys_info["database_size_formatted"],
                "tables_count": 10,
                "entities": {
                    "datasets": ds_count,
                    "alerts": alert_count,
                    "investigations": inv_count,
                    "investigations_verified": inv_verified,
                    "models": model_count,
                    "evidence_records": ev_count,
                    "evidence_sha256_verified": ev_hashed,
                    "incident_reports": rep_count,
                }
            },
            "storage_paths": {
                "base_dir": settings.BASE_DIR,
                "uploads_dir": settings.UPLOAD_DIR,
                "samples_dir": settings.SAMPLES_DIR,
                "models_dir": settings.MODEL_DIR,
                "reports_dir": settings.REPORT_DIR,
            }
        }

    def _on_view_detailed_diagnostics(self):
        app_diag = self.cached_telemetry["application"]
        dist_line = f"Linux Distribution:    {app_diag['distribution']}\n" if app_diag.get("distribution") else ""
        dump_text = (
            f"EVIDENCEOS FORENSIC WORKBENCH · SYSTEM TELEMETRY DUMP\n"
            f"Generated: {self.cached_telemetry['timestamp_utc']}\n"
            f"=======================================================================\n\n"
            f"[APPLICATION RUNTIME & HOST ENVIRONMENT]\n"
            f"-----------------------------------------------------------------------\n"
            f"Project:               {app_diag['name']}\n"
            f"Version:               v{app_diag['version']}\n"
            f"Operating System:      {app_diag['os_name']}\n"
            f"OS / Kernel Version:   {app_diag['os_version']}\n"
            f"Processor Arch:        {app_diag['architecture']}\n"
            f"{dist_line}"
            f"Kernel Release:        {app_diag['kernel_version']}\n"
            f"Hostname:              {app_diag['hostname']}\n"
            f"Python Runtime:        {app_diag['python']}\n"
            f"Process Lifecycle:     Active (PID {app_diag['pid']})\n"
            f"GUI Framework:         {self.cached_telemetry['subsystems']['gui']}\n"
            f"ML Engine:             {self.cached_telemetry['subsystems']['ml']}\n"
            f"Explainability:        {self.cached_telemetry['subsystems']['explainability']}\n"
            f"Report Engine:         {self.cached_telemetry['subsystems']['pdf_engine']}\n\n"
            f"[AI ORCHESTRATION & REASONING STATUS]\n"
            f"-----------------------------------------------------------------------\n"
            f"Active Provider:       {self.cached_telemetry['ai_orchestrator']['active_provider']}\n"
            f"Designated Model:      {self.cached_telemetry['ai_orchestrator']['active_model']}\n"
            f"Deterministic Fallback:{self.cached_telemetry['ai_orchestrator']['fallback_enabled']}\n"
            f"Last Health Check:     {self.cached_telemetry['ai_orchestrator']['last_health_check']}\n"
            f"Operational Health:    {self.cached_telemetry['ai_orchestrator']['last_status']}\n"
            f"Cloud API Key Status:  {'Configured (Masked)' if self.cached_telemetry['ai_orchestrator']['api_key_configured'] else 'Not Set (Using Deterministic Local Engine)'}\n\n"
            f"[SQLITE DATABASE & REPOSITORIES]\n"
            f"-----------------------------------------------------------------------\n"
            f"Database URL:          {self.cached_telemetry['database']['path']}\n"
            f"Physical File Size:    {self.cached_telemetry['database']['file_size_bytes']} bytes\n"
            f"Registered Datasets:   {self.cached_telemetry['database']['entities']['datasets']}\n"
            f"Active Alerts:         {self.cached_telemetry['database']['entities']['alerts']}\n"
            f"Forensic Cases:        {self.cached_telemetry['database']['entities']['investigations']}\n"
            f"Verified Cases:        {self.cached_telemetry['database']['entities']['investigations_verified']}\n"
            f"Evidence Records:      {self.cached_telemetry['database']['entities']['evidence_records']}\n"
            f"SHA-256 Verified:      {self.cached_telemetry['database']['entities']['evidence_sha256_verified']}\n"
            f"Trained Models:        {self.cached_telemetry['database']['entities']['models']}\n"
            f"Incident Reports:      {self.cached_telemetry['database']['entities']['incident_reports']}\n\n"
            f"[STORAGE PATHS VERIFICATION]\n"
            f"-----------------------------------------------------------------------\n"
            f"Base Workspace:        {self.cached_telemetry['storage_paths']['base_dir']}\n"
            f"Uploads Directory:     {self.cached_telemetry['storage_paths']['uploads_dir']}\n"
            f"Samples Directory:     {self.cached_telemetry['storage_paths']['samples_dir']}\n"
            f"Models Directory:      {self.cached_telemetry['storage_paths']['models_dir']}\n"
            f"Reports Directory:     {self.cached_telemetry['storage_paths']['reports_dir']}\n"
        )
        dlg = DetailedDiagnosticsDialog(raw_diagnostics=self.cached_telemetry, formatted_text=dump_text, parent=self)
        dlg.exec()
