import os
import json
import pytest
from unittest.mock import patch
from PySide6.QtWidgets import QMessageBox, QDialog, QLineEdit

from app.core.config import settings
from desktop.views.settings_view import SettingsView, AdvancedAIConfigDialog, DetailedDiagnosticsDialog


def test_settings_view_ai_status_panel_and_no_prominent_form(qapp, db_session):
    """
    Requirement 1 & 2:
    - No prominent always-visible Gemini API key input or form on primary view.
    - AI status panel displays real operational status, active provider, model, and fallback.
    - Connection test truthful: reports local fallback when no key is configured.
    """
    # Ensure test environment has no key initially
    orig_key = settings.GEMINI_API_KEY
    settings.GEMINI_API_KEY = ""
    try:
        view = SettingsView()

        # Verify no direct API key text input in main view
        assert not hasattr(view, "txt_api_key")
        assert not hasattr(view, "txt_model")

        # Verify AI status panel elements
        assert view.lbl_ai_badge is not None
        assert "Gemini not configured" in view.lbl_ai_badge.text()
        assert "Local deterministic investigation" in view.lbl_active_provider.text()
        assert "no generative model" in view.lbl_active_model.text().lower()
        assert "Available" in view.lbl_fallback_status.text()
        assert view.lbl_last_check.text() != ""

        # Verify Test Connection button without fabrication
        with patch.object(QMessageBox, "information") as mock_info:
            view._on_test_ai()
            assert mock_info.called
            msg = mock_info.call_args[0][2]
            assert "Gemini is not configured" in msg
            assert "did not contact an external provider" in msg

    finally:
        settings.GEMINI_API_KEY = orig_key


def test_settings_view_7_organized_status_cards(qapp, db_session):
    """
    Requirement 4:
    - 7 organized status cards replacing raw text area.
    - Application Runtime, SQLite Database, Dataset Repository, ML Models,
      Evidence Vault, 7-Agent Engine, Report Generation.
    - Each card displays real values.
    """
    view = SettingsView()
    view.refresh_stats()

    # Verify all 7 cards exist
    assert view.card_runtime is not None
    assert view.card_db is not None
    assert view.card_datasets is not None
    assert view.card_models is not None
    assert view.card_evidence is not None
    assert view.card_agents is not None
    assert view.card_reports is not None

    # Verify real content populated in cards
    assert view.card_runtime.content_layout.count() >= 3
    assert view.card_db.content_layout.count() >= 3
    assert view.card_datasets.content_layout.count() >= 3
    assert view.card_models.content_layout.count() >= 3
    assert view.card_evidence.content_layout.count() >= 3
    assert view.card_agents.content_layout.count() >= 3
    assert view.card_reports.content_layout.count() >= 3

    # Check cached telemetry
    assert "application" in view.cached_telemetry
    assert "database" in view.cached_telemetry
    assert "entities" in view.cached_telemetry["database"]
    assert view.cached_telemetry["database"]["tables_count"] == 10


def test_advanced_ai_config_dialog_masking_and_persistence(qapp, tmp_path):
    """
    Requirement 3:
    - Advanced configuration dialog masks keys by default.
    - Safely persists configuration without exposing secrets.
    """
    orig_key = settings.GEMINI_API_KEY
    orig_model = settings.GEMINI_MODEL
    orig_fallback = settings.USE_LOCAL_FALLBACK

    try:
        dlg = AdvancedAIConfigDialog()
        # Verify password masking
        assert dlg.txt_api_key.echoMode() == QLineEdit.Password

        # Toggle visibility
        dlg._toggle_key_visibility()
        assert dlg.txt_api_key.echoMode() == QLineEdit.Normal
        dlg._toggle_key_visibility()
        assert dlg.txt_api_key.echoMode() == QLineEdit.Password

        # Set provider to Gemini and save
        dlg.combo_provider.setCurrentIndex(1)
        dlg.txt_api_key.setText("test-gemini-secret-key-12345")
        dlg.txt_model.setText("gemini-2.5-pro")
        dlg.chk_fallback.setChecked(True)

        with patch.object(dlg, "_persist_to_env") as mock_env:
            dlg._on_save()
            assert mock_env.called
            assert mock_env.call_args[0][0] == "test-gemini-secret-key-12345"
            assert mock_env.call_args[0][1] == "gemini-2.5-pro"

        assert settings.GEMINI_API_KEY == "test-gemini-secret-key-12345"
        assert settings.GEMINI_MODEL == "gemini-2.5-pro"

    finally:
        settings.GEMINI_API_KEY = orig_key
        settings.GEMINI_MODEL = orig_model
        settings.USE_LOCAL_FALLBACK = orig_fallback


def test_detailed_diagnostics_dialog_and_export(qapp, tmp_path):
    """
    Requirement 4 & 5:
    - Detailed diagnostics modal displays technical telemetry.
    - Exports diagnostics to structured JSON report.
    """
    sample_diag = {
        "timestamp_utc": "2026-10-20T23:25:00Z",
        "application": {"name": "EVIDENCEOS", "version": "1.0.0"},
        "database": {"engine": "SQLite", "status": "connected"},
    }
    sample_text = "EVIDENCEOS TEST TELEMETRY DUMP"

    dlg = DetailedDiagnosticsDialog(raw_diagnostics=sample_diag, formatted_text=sample_text)
    assert dlg.txt_telemetry.toPlainText() == sample_text

    export_file = str(tmp_path / "test_diag_export.json")
    with patch("desktop.views.settings_view.QFileDialog.getSaveFileName", return_value=(export_file, "JSON Diagnostic Report (*.json)")):
        with patch.object(QMessageBox, "information"):
            dlg._on_export()

    assert os.path.exists(export_file)
    with open(export_file, "r", encoding="utf-8") as f:
        loaded = json.load(f)
    assert loaded["application"]["name"] == "EVIDENCEOS"
