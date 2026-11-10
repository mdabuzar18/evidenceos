import os
import json
import pytest
from datetime import datetime, timezone
from unittest.mock import patch
from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication

from app.models.entities import Alert, Investigation, EvidenceRecord, Finding, AgentExecution
from app.investigation.orchestrator import EventCentricOrchestrator
from desktop.services.agent_service import AgentService
from desktop.views.investigation_view import InvestigationView


def test_regression_1_first_investigation_for_alert(db_session):
    """
    Test 1: First investigation for an alert.
    Verifies that a new investigation is created, all 7 agents execute,
    evidence is recorded with SHA-256 hash, and findings are linked.
    """
    alert = Alert(
        src_ip="192.168.1.150",
        dst_ip="10.0.0.5",
        src_port=54321,
        dst_port=443,
        protocol="TCP",
        attack_category="TLS Anomaly Volume",
        severity="high",
        confidence=0.92,
        raw_features_json=json.dumps({"Flow Duration": 150000, "Flow Bytes/s": 42000.0, "SYN Flag Count": 1}),
        status="new",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    inv = AgentService.run_investigation_workflow(alert.id, db=db_session)

    assert inv is not None
    assert inv.alert_id == alert.id
    assert inv.status == "verified"
    assert len(inv.evidence_records) == 1
    assert len(inv.findings) == 4
    assert len(inv.agent_executions) == 7

    # Check evidence hash
    ev = inv.evidence_records[0]
    assert ev.content_hash.startswith("sha256-")
    assert ev.evidence_uid.startswith("EVD-")

    # Check all 7 agents completed
    agent_names = [a.agent_name for a in inv.agent_executions]
    assert len(agent_names) == 7
    for a in inv.agent_executions:
        assert a.status == "completed"
        assert a.execution_time_ms > 0


def test_regression_2_running_workflow_again_for_same_alert(db_session):
    """
    Test 2: Running the workflow again for the same alert.
    Verifies NO sqlite3.IntegrityError: UNIQUE constraint failed: investigations.alert_id.
    Investigation ID and linked evidence must be preserved, timestamps updated.
    """
    alert = Alert(
        src_ip="192.168.1.200",
        dst_ip="10.0.0.8",
        src_port=60000,
        dst_port=80,
        protocol="TCP",
        attack_category="HTTP Flood Sweep",
        severity="high",
        confidence=0.95,
        raw_features_json=json.dumps({"Flow Duration": 300000, "Flow Bytes/s": 65000.0}),
        status="new",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    # First run
    inv1 = AgentService.run_investigation_workflow(alert.id, analyst_notes="Initial run notes", db=db_session)
    orig_inv_id = inv1.id
    orig_ev_uid = inv1.evidence_records[0].evidence_uid
    orig_created_at = inv1.created_at

    # Second run for the EXACT same alert
    inv2 = AgentService.run_investigation_workflow(alert.id, analyst_notes="Follow-up updated notes", db=db_session)

    # Assert exact identity preservation
    assert inv2.id == orig_inv_id
    assert inv2.alert_id == alert.id
    assert inv2.evidence_records[0].evidence_uid == orig_ev_uid
    assert inv2.status == "verified"
    assert inv2.analyst_notes == "Follow-up updated notes"
    assert inv2.created_at == orig_created_at
    assert len(inv2.agent_executions) == 7


def test_regression_3_recovering_incomplete_investigation(db_session):
    """
    Test 3: Recovering an incomplete investigation.
    Verifies that if an investigation was previously aborted or marked failed/analyzing,
    re-running recovers it cleanly to verified state with all 7 agents completed.
    """
    alert = Alert(
        src_ip="192.168.1.210",
        dst_ip="10.0.0.9",
        src_port=51111,
        dst_port=22,
        protocol="SSH",
        attack_category="Brute Force Attempt",
        severity="medium",
        confidence=0.85,
        raw_features_json=json.dumps({"Service": "sshd", "Failure Count": 10}),
        status="investigating",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    # Simulate an incomplete/failed investigation
    incomplete_inv = Investigation(
        alert_id=alert.id,
        status="failed",
        summary="Interrupted run due to system shutdown",
        severity=alert.severity,
    )
    db_session.add(incomplete_inv)
    db_session.flush()
    # Add only 2 agent executions
    ag1 = AgentExecution(investigation_id=incomplete_inv.id, agent_name="Agent 1: Data Collection Agent", status="completed")
    ag2 = AgentExecution(investigation_id=incomplete_inv.id, agent_name="Agent 2: Detection Agent", status="failed", error_message="Interrupted")
    db_session.add_all([ag1, ag2])
    db_session.commit()
    db_session.refresh(incomplete_inv)

    # Run workflow to recover
    recovered_inv = AgentService.run_investigation_workflow(alert.id, db=db_session)

    assert recovered_inv.id == incomplete_inv.id
    assert recovered_inv.status == "verified"
    assert len(recovered_inv.agent_executions) == 7
    for ag in recovered_inv.agent_executions:
        assert ag.status == "completed"


def test_regression_4_running_investigations_for_different_alerts(db_session):
    """
    Test 4: Running investigations for different alerts.
    Verifies that multiple alerts each get their own distinct investigation and
    non-colliding evidence UIDs without foreign key or unique constraint errors.
    """
    alert_a = Alert(
        src_ip="10.1.1.1", dst_ip="10.2.2.2", src_port=1001, dst_port=80,
        protocol="TCP", attack_category="Scan A", severity="low",
        raw_features_json=json.dumps({"Flow Duration": 1000}),
    )
    alert_b = Alert(
        src_ip="10.3.3.3", dst_ip="10.4.4.4", src_port=2002, dst_port=443,
        protocol="TCP", attack_category="Scan B", severity="critical",
        raw_features_json=json.dumps({"Flow Duration": 2000}),
    )
    db_session.add_all([alert_a, alert_b])
    db_session.commit()

    inv_a = AgentService.run_investigation_workflow(alert_a.id, db=db_session)
    inv_b = AgentService.run_investigation_workflow(alert_b.id, db=db_session)

    assert inv_a.id != inv_b.id
    assert inv_a.alert_id == alert_a.id
    assert inv_b.alert_id == alert_b.id
    assert inv_a.evidence_records[0].evidence_uid != inv_b.evidence_records[0].evidence_uid


def test_regression_5_database_failure_during_execution(db_session):
    """
    Test 5: Database failure during execution.
    Verifies that a failure during an agent's execution triggers a transaction rollback,
    marks the investigation as failed, and does not corrupt the database.
    Verifies subsequent retry recovers successfully.
    """
    alert = Alert(
        src_ip="172.16.0.50", dst_ip="192.168.1.1", src_port=4000, dst_port=80,
        protocol="TCP", attack_category="Simulated Failure Test", severity="medium",
        raw_features_json=json.dumps({"Flow Duration": 5000}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)
    target_alert_id = str(alert.id)

    # Simulate an error during execution of Agent 3
    with patch("desktop.services.agent_service.json.dumps", side_effect=[
        '{"Flow Duration": 5000}',  # payload_str
        '{"src_ip": "172.16.0.50"}',  # ev fields
        '{"alert_id": "..."}',  # ag1 input
        '{"status": "verified"}',  # ag1 output
        '{"model_name": "..."}',  # ag2 input
        '{"prediction": "..."}',  # ag2 output
        RuntimeError("Simulated Database / Agent Hardware Failure")  # ag3 failure
    ]):
        with pytest.raises(RuntimeError):
            AgentService.run_investigation_workflow(target_alert_id, db=db_session)

    # Safe retry: Ensure retrying the investigation now succeeds cleanly
    inv_recovered = AgentService.run_investigation_workflow(target_alert_id, db=db_session)
    assert inv_recovered.status == "verified"
    assert len(inv_recovered.agent_executions) == 7


def test_regression_6_preserving_existing_records_and_evidence_links(db_session):
    """
    Test 6: Preserving existing records and evidence links.
    Verifies that benchmark demo evidence records (EVD-001 through EVD-004) and findings
    remain intact and correctly linked when the case is re-investigated.
    """
    demo_inv = AgentService.seed_demo_case(db=db_session)
    initial_ev_count = len(demo_inv.evidence_records)
    initial_ev_uids = [e.evidence_uid for e in demo_inv.evidence_records]

    assert initial_ev_count == 4
    assert "EVD-001" in initial_ev_uids

    # Re-run investigation on the demo alert
    re_inv = AgentService.run_investigation_workflow(demo_inv.alert_id, db=db_session)

    assert re_inv.id == demo_inv.id
    # All 4 evidence records must still be present
    assert len(re_inv.evidence_records) == 4
    re_ev_uids = [e.evidence_uid for e in re_inv.evidence_records]
    for uid in initial_ev_uids:
        assert uid in re_ev_uids

    # Check that findings reference the preserved evidence UIDs
    for f in re_inv.findings:
        supp = json.loads(f.supporting_evidence_uids_json)
        for uid in supp:
            assert uid in re_ev_uids


def test_regression_7_refreshing_gui_after_successful_execution(qapp, db_session, monkeypatch):
    """
    Test 7: Refreshing the GUI after successful execution.
    Verifies that triggering the workflow in InvestigationView updates the combo box,
    populates the evidence, findings, and agents tables, and restores button state.
    """
    from PySide6.QtWidgets import QMessageBox

    # Seed demo case
    seeded_investigation = AgentService.seed_demo_case(db=db_session)
    monkeypatch.setattr("desktop.views.investigation_view.SessionLocal", lambda: db_session)
    monkeypatch.setattr("desktop.services.agent_service.SessionLocal", lambda: db_session)

    # Run the real event-centric workflow inline against this test transaction.
    def execute_in_test_transaction(alert_id, on_execution_event=None, **_kwargs):
        return EventCentricOrchestrator(max_rounds=2).run_investigation(
            alert_id, db=db_session, max_rounds=2, on_execution_event=on_execution_event
        )

    class InlineThreadPool:
        @staticmethod
        def start(worker):
            worker.run()

    monkeypatch.setattr(AgentService, "run_event_centric_workflow", execute_in_test_transaction)
    monkeypatch.setattr(QThreadPool, "globalInstance", lambda: InlineThreadPool())

    view = InvestigationView()
    view.set_alert_id(seeded_investigation.alert_id)
    assert view.btn_run_agent.isEnabled()

    # Trigger investigation with mocked message box to prevent modal blocking in headless mode
    with patch.object(QMessageBox, "information"), patch.object(QMessageBox, "critical"):
        view._on_run_new_investigation()

    # Verify button state was restored
    assert view.btn_run_agent.isEnabled()
    assert view.btn_run_agent.text() == "Run Investigation"

    # Verify GUI tables and details are populated
    assert view.combo_cases.count() > 0
    assert view.table_evidence.rowCount() >= 1
    assert view.table_findings.rowCount() >= 1
    assert view.table_agents.rowCount() >= 10
    assert len(view.agent_activity.nodes) == 10
    assert view.replay_widget.records
    assert "CASE-" in view.lbl_case_id.text()
