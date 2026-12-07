import os
import pytest
from PySide6.QtWidgets import QApplication, QScrollArea
from PySide6.QtCore import Qt

from desktop.main_window import MainWindow
from desktop.views.explorer_view import EvidenceGraphWidget
from desktop.views.overview_view import OverviewView
from desktop.views.investigation_view import InvestigationView
from app.models.entities import Alert, IncidentReport, Investigation
from desktop.views.reports_view import ReportsView
from unittest.mock import patch


def test_main_window_structure_and_navigation(qapp):
    window = MainWindow()
    assert window.stack.count() == 10
    assert window.nav_list.count() == 10
    assert [window.nav_list.item(i).text() for i in (0, 3, 8, 9)] == ["Alerts", "Investigations", "Reports", "Settings"]
    assert all(window.nav_list.item(i).isHidden() for i in (1, 2, 4, 5, 6, 7))

    # Test switching to every tab (including Domain Intelligence and Research Evaluation)
    for i in range(10):
        window.switch_tab(i)
        assert window.stack.currentIndex() == i
        assert window.nav_list.currentRow() == i


def test_window_resizing_and_no_clipping(qapp):
    window = MainWindow()
    for w, h in ((900, 620), (1080, 700), (1280, 820), (1440, 900)):
        window.resize(w, h)
        window.show()
        qapp.processEvents()
        alerts = window.view_overview
        splitter = alerts.workspace_splitter
        assert splitter.width() <= window.stack.width()
        assert splitter.widget(0).width() + splitter.widget(1).width() <= splitter.width()
        assert alerts.btn_investigate.geometry().right() <= alerts.width()
        if alerts.event_list.isVisible():
            assert alerts.event_list.geometry().bottom() <= alerts.btn_refresh.geometry().top()

    window.switch_tab(3)
    investigation = window.view_investigation
    scroll = investigation.findChild(QScrollArea)
    for w, h in ((900, 620), (1280, 820), (1440, 900)):
        window.resize(w, h)
        qapp.processEvents()
        content = scroll.widget()
        assert content.width() <= scroll.viewport().width()
        assert investigation.combo_cases.geometry().right() <= content.width()
        assert investigation.btn_run_agent.geometry().right() <= content.width()
        assert investigation.table_questions.horizontalScrollBar().maximum() == 0
        assert investigation.table_evidence.horizontalScrollBar().maximum() == 0


def test_alert_queue_uses_persisted_event_and_hands_off_selected_id(qapp, db_session, monkeypatch):
    monkeypatch.setattr("desktop.views.overview_view.SessionLocal", lambda: db_session)
    alert = Alert(
        src_ip="203.0.113.8", dst_ip="203.0.113.19", src_port=51000,
        dst_port=443, protocol="TCP", attack_category="Observed classification",
        severity="high", confidence=0.73, raw_features_json="{}", status="new",
    )
    db_session.add(alert)
    db_session.flush()
    view = OverviewView()
    assert view.event_list.count() == 1
    assert view.selected_alert_id is None
    assert not view.btn_investigate.isEnabled()

    view.event_list.setCurrentRow(0)
    qapp.processEvents()
    assert view.selected_alert_id == alert.id
    assert view.fingerprint.lbl_event_id.text() == f"EVT-{alert.id[:8].upper()}  /  SYNTHETIC BENCHMARK"
    assert view.fingerprint.lbl_event_type.text() == "Observed classification"
    assert "73.0%" in view.fingerprint.lbl_confidence.text()
    assert view.availability.labels["Traffic"].text().startswith("NOT AVAILABLE")
    assert view.btn_investigate.isEnabled()

    seen = []
    view.investigate_event.connect(seen.append)
    view._investigate_selected()
    assert seen == [alert.id]


def test_alert_queue_empty_state_has_no_synthetic_records(qapp, db_session, monkeypatch):
    monkeypatch.setattr("desktop.views.overview_view.SessionLocal", lambda: db_session)
    view = OverviewView()
    assert view.event_list.count() == 0
    assert not view.empty_state.isHidden()
    assert not view.btn_investigate.isEnabled()


def test_alert_queue_sorts_filters_and_shows_only_real_related_events(qapp, db_session, monkeypatch):
    monkeypatch.setattr("desktop.views.overview_view.SessionLocal", lambda: db_session)
    earlier = Alert(src_ip="203.0.113.70", dst_ip="203.0.113.80", src_port=5000, dst_port=443, severity="low", raw_features_json='{"bytes":4}')
    later = Alert(src_ip="203.0.113.70", dst_ip="203.0.113.81", src_port=5001, dst_port=80, severity="high", raw_features_json='{"bytes":8}')
    unrelated = Alert(src_ip="198.51.100.20", dst_ip="198.51.100.30", severity="medium", raw_features_json="{}")
    db_session.add_all([earlier, later, unrelated])
    db_session.flush()

    view = OverviewView()
    assert view.event_list.count() == 3
    assert view.selected_alert_id is None
    view.combo_sort.setCurrentText("Oldest")
    assert view.event_list.item(0).data(Qt.UserRole) == earlier.id
    view.combo_severity.setCurrentText("High")
    assert view.event_list.count() == 1
    assert view.event_list.item(0).data(Qt.UserRole) == later.id
    view.combo_severity.setCurrentIndex(0)
    view.event_list.setCurrentItem(next(view.event_list.item(i) for i in range(view.event_list.count()) if view.event_list.item(i).data(Qt.UserRole) == later.id))
    assert view.timeline.entries_layout.count() == 2  # selected alert plus one persisted related alert
    assert view.availability.labels["Traffic"].text().startswith("AVAILABLE")


def test_main_window_handoff_loads_the_exact_selected_event(qapp, db_session, monkeypatch):
    alert = Alert(
        src_ip="203.0.113.33", dst_ip="203.0.113.44", src_port=4040,
        dst_port=8443, protocol="TCP", attack_category="Specific test classification",
        severity="medium", raw_features_json="{}", status="new",
    )
    db_session.add(alert)
    db_session.flush()
    monkeypatch.setattr("desktop.views.overview_view.SessionLocal", lambda: db_session)
    monkeypatch.setattr("desktop.views.investigation_view.SessionLocal", lambda: db_session)
    monkeypatch.setattr("desktop.views.reports_view.SessionLocal", lambda: db_session)
    window = MainWindow()
    window.open_investigation_for_alert(alert.id)
    qapp.processEvents()

    assert window.stack.currentIndex() == 3
    assert window.view_investigation.selected_alert_id == alert.id
    assert window.view_investigation.lbl_case_id.text() == f"EVT-{alert.id[:8].upper()} · NOT YET INVESTIGATED"
    assert "203.0.113.33:4040" in window.view_investigation.lbl_meta_5tuple.text()
    assert "Specific test classification" in window.view_investigation.lbl_meta_pred.text()


def test_investigation_does_not_auto_select_the_first_case(qapp, db_session, monkeypatch):
    alert = Alert(src_ip="203.0.113.50", dst_ip="203.0.113.51", raw_features_json="{}")
    db_session.add(alert)
    db_session.flush()
    investigation = Investigation(alert_id=alert.id, summary="Persisted case", status="open")
    db_session.add(investigation)
    db_session.flush()
    monkeypatch.setattr("desktop.views.investigation_view.SessionLocal", lambda: db_session)

    view = InvestigationView()
    assert view.selected_inv_id is None
    assert view.combo_cases.currentIndex() == -1
    assert view.lbl_case_id.text() == "No investigation selected"


def test_investigation_human_decision_is_persisted_after_confirmation(qapp, db_session, monkeypatch):
    alert = Alert(src_ip="203.0.113.60", dst_ip="203.0.113.61", raw_features_json="{}")
    db_session.add(alert)
    db_session.flush()
    investigation = Investigation(alert_id=alert.id, summary="Stored summary", status="open")
    db_session.add(investigation)
    db_session.flush()
    monkeypatch.setattr("desktop.views.investigation_view.SessionLocal", lambda: db_session)
    monkeypatch.setattr("desktop.services.agent_service.SessionLocal", lambda: db_session)

    view = InvestigationView()
    view.set_alert_id(alert.id)
    from PySide6.QtWidgets import QMessageBox
    with patch("desktop.views.investigation_view.QMessageBox.question", return_value=QMessageBox.Yes), \
         patch("desktop.views.investigation_view.QMessageBox.information"), \
         patch("desktop.views.investigation_view.QInputDialog.getMultiLineText", return_value=("", True)):
        view._set_human_verdict("false_positive")

    persisted = db_session.query(Investigation).filter_by(id=investigation.id).one()
    assert persisted.human_review_status == "false_positive"
    assert persisted.reviewed_at is not None


def test_reports_view_empty_state_does_not_generate_report(qapp, db_session, monkeypatch):
    monkeypatch.setattr("desktop.views.reports_view.SessionLocal", lambda: db_session)
    with patch("desktop.views.reports_view.ReportService.generate_report") as generate:
        view = ReportsView()
        assert view.table_reports.rowCount() == 0
        assert not view.empty_state.isHidden()
        assert view.splitter.isHidden()
        generate.assert_not_called()


def test_reports_view_loads_actual_case_and_exports_files(qapp, db_session, monkeypatch, tmp_path):
    monkeypatch.setattr("desktop.views.reports_view.SessionLocal", lambda: db_session)
    alert = Alert(src_ip="198.51.100.5", dst_ip="198.51.100.6", raw_features_json="{}")
    db_session.add(alert)
    db_session.flush()
    investigation = Investigation(alert_id=alert.id, summary="Stored investigation summary", status="unresolved")
    db_session.add(investigation)
    db_session.flush()
    pdf = tmp_path / "case.pdf"
    js = tmp_path / "case.json"
    pdf.write_bytes(b"pdf")
    js.write_text('{"stored": true}', encoding="utf-8")
    report = IncidentReport(
        investigation_id=investigation.id, title="Stored report", summary="Stored report summary",
        severity="medium", status="generated", pdf_path=str(pdf), json_path=str(js),
    )
    db_session.add(report)
    db_session.flush()

    view = ReportsView()
    assert view.table_reports.rowCount() == 1
    assert view.table_reports.item(0, 0).text() == f"CASE-{investigation.id[:8].upper()}"
    assert view.table_reports.item(0, 1).text() == f"EVT-{alert.id[:8].upper()}"
    assert view.txt_summary.toPlainText() == "Stored report summary"

    pdf_copy = tmp_path / "copy.pdf"
    json_copy = tmp_path / "copy.json"
    with patch("desktop.views.reports_view.QFileDialog.getSaveFileName", side_effect=[(str(pdf_copy), ""), (str(json_copy), "")]):
        view._export_current_pdf()
        view._export_current_json()
    assert pdf_copy.read_bytes() == b"pdf"
    assert json_copy.read_text(encoding="utf-8") == '{"stored": true}'


def test_evidence_graph_bounds(qapp):
    graph = EvidenceGraphWidget()
    graph.resize(800, 500)
    qapp.processEvents()

    gw = graph.width()
    gh = graph.height()
    for n in graph.nodes:
        nx, ny = graph.get_node_coords(n)
        assert 0 <= nx <= gw, f"Graph node {n['id']} X {nx} exceeded width {gw}"
        assert 0 <= ny <= gh, f"Graph node {n['id']} Y {ny} exceeded height {gh}"
    graph.deleteLater()
    qapp.processEvents()


def test_light_mode_toggle_and_visual_consistency(qapp):
    from desktop.theme import MATERIALS
    from desktop.widgets.glass import GlisseMaterial

    window = MainWindow()
    window.show()
    qapp.processEvents()

    # Default should be dark mode
    window.toggle_theme(force_light=False)
    qapp.processEvents()
    assert window.is_light_mode is False
    assert "☀" in window.btn_theme_toggle.text()
    assert GlisseMaterial.is_light_mode is False
    assert MATERIALS.text_primary == "#f8fafc"

    # Toggle to Light Mode
    window.toggle_theme(force_light=True)
    qapp.processEvents()
    assert window.is_light_mode is True
    assert "🌙" in window.btn_theme_toggle.text()
    assert GlisseMaterial.is_light_mode is True
    assert MATERIALS.text_primary == "#0f172a"
    assert GlisseMaterial.TEXT_PRIMARY.name() == "#0f172a"
    assert window.view_settings.chk_light_mode.isChecked() is True

    # Cycle across all 10 views in light mode to verify no rendering crash or exception
    for i in range(window.stack.count()):
        window.switch_tab(i)
        qapp.processEvents()
        assert window.stack.currentIndex() == i

    assert window.view_evaluation.lbl_det_metadata.wordWrap() is True
    assert hasattr(window.view_investigation.agent_activity, "progress_bar")

    # Toggle back to Dark Mode
    window.toggle_theme(force_light=False)
    qapp.processEvents()
    assert window.is_light_mode is False
    assert GlisseMaterial.is_light_mode is False
    assert MATERIALS.text_primary == "#f8fafc"
    assert window.view_settings.chk_light_mode.isChecked() is False

    window.close()
    window.deleteLater()
    qapp.processEvents()
