import os
import json
import pytest
from unittest.mock import patch
from PySide6.QtWidgets import QApplication

from app.database.session import SessionLocal
from app.models.entities import (
    Alert, Investigation, IncidentReport, EvidenceRecord,
    Finding, HypothesisRecord, AgentExecution,
)
from desktop.services.report_service import ReportService
from desktop.views.reports_view import ReportsView


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_dossier_studio_full_12_sections_and_provenance(qapp, db_session, monkeypatch, tmp_path):
    monkeypatch.setattr("desktop.views.reports_view.SessionLocal", lambda: db_session)
    # 1. Create a benchmark alert
    alert_bench = Alert(
        source_dataset_id="cicids2017_flow_capture",
        src_ip="192.168.10.50",
        dst_ip="172.16.0.1",
        src_port=44210,
        dst_port=80,
        protocol="TCP",
        attack_category="DDoS-LOIC-HTTP",
        confidence=0.985,
    )
    db_session.add(alert_bench)
    db_session.flush()

    inv_bench = Investigation(
        alert_id=alert_bench.id,
        status="completed",
        severity="high",
        summary="High-volume asymmetric HTTP flood targeting web application perimeter.",
    )
    db_session.add(inv_bench)
    db_session.flush()

    # Add evidence record
    ev = EvidenceRecord(
        investigation_id=inv_bench.id,
        evidence_uid="EV-001",
        content_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        source_dataset_id="cicids2017_flow_capture",
        source_row_id="42",
        field_references_json=json.dumps({"Flow Duration": 120000, "Total Fwd Packets": 540}),
    )
    db_session.add(ev)

    # Add hypothesis record
    hyp = HypothesisRecord(
        investigation_id=inv_bench.id,
        hypothesis_uid="H1",
        category="malicious_intrusion",
        statement="Active DDoS HTTP flood targeting public web service.",
        rationale="Elevated packet frequency on port 80 indicates volumetric attack.",
        status="supported",
        evaluation_explanation="Evidence EV-001 shows extreme packet arrival rate matching LOIC signature.",
        supporting_evidence_uids_json=json.dumps(["EV-001"]),
    )
    db_session.add(hyp)

    # Add agent execution
    ag = AgentExecution(
        investigation_id=inv_bench.id,
        agent_name="traffic_analyst",
        status="completed",
        execution_time_ms=120,
    )
    db_session.add(ag)

    # Add finding
    fnd = Finding(
        investigation_id=inv_bench.id,
        finding_uid="FND-001",
        finding_type="statistical_anomaly",
        description="Forward packet rate exceeds 99.9th percentile baseline.",
        confidence=0.96,
        verification_status="verified",
        supporting_evidence_uids_json=json.dumps(["EV-001"]),
    )
    db_session.add(fnd)
    db_session.flush()

    # Generate dossier
    rep_bench = ReportService.generate_report(inv_bench.id, analyst_name="Lead SOC Specialist", db=db_session)
    assert rep_bench is not None
    assert os.path.isfile(rep_bench.pdf_path)
    assert os.path.isfile(rep_bench.json_path)

    # 2. Instantiate ReportsView
    view = ReportsView()
    assert view.table_reports.rowCount() >= 1
    assert not view.splitter.isHidden()
    assert view.empty_state.isHidden()

    # Select our generated benchmark report
    view._select_report(rep_bench.id)
    assert view.selected_report.id == rep_bench.id
    assert "BENCHMARK RESEARCH DATASET (CICIDS2017)" in view.lbl_provenance_badge.text()

    # Verify document content rendered in doc_viewer
    doc_text = view.doc_viewer.toPlainText()

    # Check key sections
    assert "EVIDENCEOS FORENSIC INCIDENT INVESTIGATION DOSSIER" in doc_text
    assert f"CASE-{inv_bench.id[:8].upper()}" in doc_text
    assert "BENCHMARK RESEARCH DATASET (CICIDS2017)" in doc_text
    assert "1. Executive Incident Summary" in doc_text
    assert "2. Event Fingerprint & Network Flow Telemetry" in doc_text
    assert "192.168.10.50" in doc_text
    assert "172.16.0.1" in doc_text
    assert "3. Forensic Investigation Methodology" in doc_text
    assert "4. Chronological Investigation Timeline" in doc_text
    assert "5. Multi-Agent Pipeline Execution Summary" in doc_text
    assert "Traffic Analyst" in doc_text
    assert "6. Cryptographic Evidence Chain-of-Custody" in doc_text
    assert "EV-001" in doc_text
    assert "7. Competing Hypothesis Evaluation (Triad ACH)" in doc_text
    assert "SUPPORTED" in doc_text
    assert "8. Multi-Agent Ground-Truth Findings" in doc_text
    assert "FND-001" in doc_text
    assert "9. Explainability & Anomaly Attribution Findings" in doc_text
    assert "11. Actionable Remediation Guidance" in doc_text
    assert "12. Investigation Limitations & Missing Telemetry" in doc_text
    assert "Forensic Evidence Integrity & Custody Seal" in doc_text
    assert "RFC 4998" in doc_text

    # Verify backward compatibility summary text
    assert view.txt_summary.toPlainText() == rep_bench.summary

    # 3. Test Searching and Filtering
    # Search by partial IP
    view.txt_search.setText("192.168.10.50")
    assert view.table_reports.rowCount() >= 1

    # Search for non-existent text
    view.txt_search.setText("non_existent_case_query_xyz")
    assert view.table_reports.rowCount() == 0

    # Reset search
    view.txt_search.clear()
    assert view.table_reports.rowCount() >= 1

    # Provenance filter
    view.combo_filter_provenance.setCurrentText("Enterprise Telemetry")
    # All our test cases so far are benchmark
    # So benchmark reports should be filtered out
    assert all("Enterprise" in view.table_reports.item(r, 3).text() for r in range(view.table_reports.rowCount()))

    view.combo_filter_provenance.setCurrentText("All Datasets")
    assert view.table_reports.rowCount() >= 1

    view.deleteLater()
    qapp.processEvents()


def test_dossier_studio_export_handlers(qapp, db_session, monkeypatch, tmp_path):
    monkeypatch.setattr("desktop.views.reports_view.SessionLocal", lambda: db_session)
    alert = Alert(
        source_dataset_id="enterprise_internal_tap",
        src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=443,
        attack_category="PortScan", confidence=0.85,
    )
    db_session.add(alert)
    db_session.flush()
    inv = Investigation(alert_id=alert.id, status="open", severity="medium")
    db_session.add(inv)
    db_session.flush()

    rep = ReportService.generate_report(inv.id, db=db_session)

    view = ReportsView()
    view._select_report(rep.id)
    assert view.btn_export_pdf.isEnabled()
    assert view.btn_export_json.isEnabled()
    assert view.btn_open_pdf.isEnabled()

    export_pdf_target = str(tmp_path / "exported_dossier.pdf")
    export_json_target = str(tmp_path / "exported_dossier.json")

    with patch("desktop.views.reports_view.QFileDialog.getSaveFileName", side_effect=[
        (export_pdf_target, ""),
        (export_json_target, ""),
    ]):
        view._export_current_pdf()
        view._export_current_json()

    assert os.path.isfile(export_pdf_target)
    assert os.path.isfile(export_json_target)
    with open(export_json_target, "r", encoding="utf-8") as jf:
        data = json.load(jf)
        assert data["case_id"] == f"CASE-{inv.id[:8].upper()}"
        assert "evidence_register" in data
        assert "provenance_type" in data

    view.deleteLater()
    qapp.processEvents()
