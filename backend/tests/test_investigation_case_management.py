"""
Comprehensive test suite verifying Investigation Execution and Case Management (Phases 1-7).
"""
import json
import pytest
from unittest.mock import patch

from app.database.session import SessionLocal
from app.models.entities import (
    Alert, Investigation, InvestigationRun, AgentRunExecution,
    EvidenceRecord, EvidenceLedgerEntry, HypothesisRecord, Dataset,
)
from desktop.services.agent_service import AgentService
from desktop.services.dataset_service import DatasetService
from desktop.views.investigation_view import InvestigationView
from backend.app.investigation.orchestrator import EventCentricOrchestrator


@pytest.fixture(scope="session")
def qapp():
    from PySide6.QtWidgets import QApplication
    app = QApplication.instance()
    if not app:
        app = QApplication([])
    return app


def test_phase1_database_audit():
    """Verify that the database contains genuine persisted entities."""
    db = SessionLocal()
    try:
        alerts_count = db.query(Alert).count()
        invs_count = db.query(Investigation).count()
        runs_count = db.query(InvestigationRun).count()
        executions_count = db.query(AgentRunExecution).count()
        evidence_count = db.query(EvidenceRecord).count()
        ledger_count = db.query(EvidenceLedgerEntry).count()

        assert alerts_count >= 1
        assert invs_count >= 1
        assert runs_count >= 1
        assert executions_count >= 10
        assert evidence_count >= 1
        assert ledger_count >= 1
    finally:
        db.close()


def test_phase2_case_and_event_selection_no_contradiction(qapp):
    """
    Verify that upon initial load or when no case is selected:
    - combo_cases has placeholder at index 0 ('— Select Investigation Case or Event —')
    - status badge is 'NO CASE SELECTED'
    - threat severity is 'SEVERITY: —'
    - btn_run_agent is disabled
    - No contradictory 'verified' badge with 'NO CASE SELECTED'
    """
    view = InvestigationView()
    view.combo_cases.setCurrentIndex(0)

    assert view.combo_cases.currentIndex() in (-1, 0)
    assert view.combo_cases.currentData() is None
    assert "Select Investigation Case or Event" in view.combo_cases.itemText(0)
    assert view.lbl_review_status.text() == "NO CASE SELECTED"
    assert view.lbl_threat_severity.text() == "SEVERITY: —"
    assert not view.btn_run_agent.isEnabled()
    assert "No investigation selected" in view.lbl_case_id.text()
    view.deleteLater()


def test_phase2_case_selection_updates_metadata(qapp):
    """
    Verify that selecting a persisted case updates the case ID,
    threat severity, review status, and metadata cleanly.
    """
    db = SessionLocal()
    try:
        inv = db.query(Investigation).filter(Investigation.status == "verified").first()
        if not inv:
            inv = db.query(Investigation).first()
        assert inv is not None
        target_inv_id = inv.id
    finally:
        db.close()

    view = InvestigationView()
    # Select the investigation
    view._load_case_details(target_inv_id)

    assert inv.id[:8].upper() in view.lbl_case_id.text()
    assert view.lbl_review_status.text() in ("CONFIRMED INCIDENT", "PENDING REVIEW", "FALSE POSITIVE")
    assert "SEVERITY:" in view.lbl_threat_severity.text()
    assert view.btn_run_agent.isEnabled()
    assert "5-Tuple:" in view.lbl_meta_5tuple.text()
    view.deleteLater()


def test_phase2_candidate_event_selection(qapp):
    """
    Verify that selecting a candidate event context shows 'NOT YET INVESTIGATED',
    'NO ANALYST REVIEW', enables the run button, and resets agent nodes.
    """
    db = SessionLocal()
    try:
        # Get an alert without an investigation or create one
        investigated = {i.alert_id for i in db.query(Investigation.alert_id).all() if i.alert_id}
        candidate = db.query(Alert).filter(~Alert.id.in_(investigated)).first()
        if not candidate:
            candidate = Alert(
                src_ip="192.168.10.15",
                dst_ip="192.168.10.50",
                src_port=45000,
                dst_port=80,
                protocol="TCP",
                attack_category="BENIGN Normal Flow",
                severity="low",
                confidence=0.98,
                raw_features_json="{}",
                status="new",
            )
            db.add(candidate)
            db.commit()
            db.refresh(candidate)
        candidate_id = candidate.id
    finally:
        db.close()

    view = InvestigationView()
    view.set_alert_id(candidate_id)

    assert "NOT YET INVESTIGATED" in view.lbl_case_id.text()
    assert view.lbl_review_status.text() == "NO ANALYST REVIEW"
    assert "SEVERITY:" in view.lbl_threat_severity.text()
    assert view.btn_run_agent.isEnabled()
    assert "Event ready for investigation" in view.agent_activity.summary.text()
    view.deleteLater()


def test_phase2_search_filtering(qapp):
    """
    Verify that typing into txt_case_search filters combo_cases items in real-time.
    """
    view = InvestigationView()
    total_items = view.combo_cases.count()
    assert total_items >= 1

    # Filter with non-matching string
    view.txt_case_search.setText("NON_EXISTENT_QUERY_XYZ_123")
    assert view.combo_cases.count() == 1  # Only placeholder remains
    assert "Select Investigation Case or Event" in view.combo_cases.itemText(0)

    # Clear filter
    view.txt_case_search.setText("")
    assert view.combo_cases.count() == total_items
    view.deleteLater()


def test_phase4_ten_agent_execution_persisted():
    """
    Verify that for a completed investigation run, all 10 agent roles
    are persisted in AgentRunExecution with valid statuses, order, and durations.
    """
    expected_agents = [
        "Contextual Question Generator",
        "Hypothesis Generator",
        "Investigation Planner",
        "Evidence Gathering Coordinator",
        "Traffic Evidence Retriever",
        "Topology Evidence Retriever",
        "Hypothesis Evaluator",
        "Investigation Flow Controller",
        "Explanation Generator",
        "Explanation Reviewer",
    ]

    db = SessionLocal()
    try:
        latest_run = db.query(InvestigationRun).order_by(InvestigationRun.id.desc()).first()
        assert latest_run is not None

        executions = db.query(AgentRunExecution).filter(
            AgentRunExecution.run_id == latest_run.id
        ).all()
        executed_agent_names = {e.agent_name for e in executions}

        for agent in expected_agents:
            assert agent in executed_agent_names, f"Expected agent '{agent}' was not recorded in run executions"

        for e in executions:
            assert e.status in ("COMPLETED", "SKIPPED", "RUNNING", "FAILED")
            assert e.execution_order >= 1
    finally:
        db.close()


def test_phase5_multiple_cases_and_ingestion(qapp):
    """
    Verify that genuine benchmark candidate events can be ingested from CIC-IDS2017
    and multiple cases can exist independently without unique constraint collisions.
    """
    db = SessionLocal()
    try:
        initial_alerts_count = db.query(Alert).count()
        alerts = DatasetService.ingest_benchmark_candidate_events(db=db)
        assert len(alerts) >= 1
        for a in alerts:
            assert a.src_ip is not None
            assert a.dst_ip is not None
            assert a.dst_port is not None
            assert a.attack_category is not None
            assert a.source_row_index is not None

        # Verify multiple investigations can exist independently
        inv_count = db.query(Investigation).count()
        assert inv_count >= 2  # A95E7932 and PortScan case both exist
    finally:
        db.close()


def test_phase6_7_execution_history_loaded_on_restart(qapp):
    """
    Verify that creating a fresh InvestigationView loads persisted execution history
    for an investigation, restoring agent node states and replay records.
    """
    db = SessionLocal()
    try:
        inv = db.query(Investigation).first()
        assert inv is not None
        inv_id = inv.id
    finally:
        db.close()

    # Simulate fresh startup
    fresh_view = InvestigationView()
    fresh_view._load_case_details(inv_id)

    assert "RUN" in fresh_view.agent_activity.summary.text().upper() or "COMPLETED" in fresh_view.agent_activity.summary.text().upper()
    # Check that at least one node has status COMPLETED
    completed_nodes = [node for node in fresh_view.agent_activity.nodes.values() if node.status.text() == "COMPLETED"]
    assert len(completed_nodes) >= 5, "Expected agent nodes to be loaded with COMPLETED state"

    fresh_view.deleteLater()
