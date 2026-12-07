import os
import tempfile
import zipfile
import pytest
from PySide6.QtWidgets import QApplication
from app.database.session import SessionLocal
from app.models.entities import IncidentReport, Alert
from desktop.services.report_service import ReportService
from desktop.views.scenario_dialog import ScenarioTourDialog, ArchitectureDefenseDialog, SCENARIO_DATABASE
from desktop.views.overview_view import OverviewView
from desktop.views.reports_view import ReportsView


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


def test_certified_vault_export_creates_valid_sha256_manifest():
    db = SessionLocal()
    try:
        report = db.query(IncidentReport).first()
        if not report:
            pytest.skip("No incident report available in local database")

        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
            vault_zip = tf.name

        try:
            res = ReportService.export_certified_vault(
                report_id=report.id,
                target_zip_path=vault_zip,
                analyst_name="Test Forensic Lead",
                db=db
            )
            assert os.path.exists(vault_zip)
            assert res["files_count"] >= 5
            assert len(res["vault_sha256"]) == 64  # Valid SHA-256 length

            with zipfile.ZipFile(vault_zip, "r") as zf:
                names = zf.namelist()
                assert "manifest.sha256" in names
                assert any("FRE_902_Chain_of_Custody_Certificate.txt" in n for n in names)
                assert any("Forensic_Dossier" in n for n in names)
                assert any("STIX21_Bundle.json" in n for n in names)

                manifest_text = zf.read("manifest.sha256").decode("utf-8")
                lines = [line.strip() for line in manifest_text.splitlines() if line.strip()]
                assert len(lines) >= 4
                for line in lines:
                    hash_val, file_val = line.split("  ", 1)
                    assert len(hash_val) == 64
        finally:
            if os.path.exists(vault_zip):
                os.remove(vault_zip)
    finally:
        db.close()


def test_scenario_dialog_data_integrity(qapp):
    assert len(SCENARIO_DATABASE) == 3
    for sc in SCENARIO_DATABASE:
        assert "title" in sc
        assert "target" in sc
        assert len(sc["stages"]) == 6
        for st in sc["stages"]:
            assert 0 <= st["tab_index"] <= 9
            assert st["stage_num"] >= 1
            assert len(st["notice_points"]) >= 1

    dlg = ScenarioTourDialog()
    assert dlg.current_scenario_idx == 0
    assert dlg.current_stage_idx == 0

    # Advance stage
    dlg._next_stage()
    assert dlg.current_stage_idx == 1
    dlg._prev_stage()
    assert dlg.current_stage_idx == 0


def test_architecture_dialog_renders_cleanly(qapp):
    dlg = ArchitectureDefenseDialog()
    assert dlg.windowTitle() == "EVIDENCEOS · Executive Architecture & Research Defense Scorecard"


def test_overview_telemetry_refresh(qapp):
    view = OverviewView()
    initial_count = len(view._all_alerts_data)
    view.refresh_telemetry()
    assert len(view._all_alerts_data) == initial_count
