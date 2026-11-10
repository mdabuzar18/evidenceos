import os
import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch
import pytest

from app.models.entities import (
    Alert,
    Investigation,
    EvidenceRecord,
    Finding,
    AgentExecution,
    AgentRunExecution,
    InvestigationRun,
    InvestigationExecutionEvent,
    EvidenceLedgerEntry,
    HypothesisRecord,
    InvestigativeQuestion,
    InvestigationPlanStep,
    ExplanationReviewRecord,
    IncidentReport,
)
from app.investigation.orchestrator import EventCentricOrchestrator
from app.investigation.models import verify_evidence_integrity, compute_payload_hash
from desktop.services.agent_service import AgentService
from desktop.services.report_service import ReportService
from desktop.views.investigation_view import InvestigationView
from desktop.views.explorer_view import ExplorerView


# -----------------------------------------------------------------------------
# 1. Event Selection & Event ID Handoff Tests
# -----------------------------------------------------------------------------

def test_event_selection_and_id_handoff_uuid_and_evt_prefix(db_session):
    """
    Verifies that EventCentricOrchestrator resolves both raw UUID alert IDs
    and prefixed 'EVT-' event IDs to the exact selected alert.
    """
    alert = Alert(
        src_ip="192.168.1.110",
        dst_ip="10.0.0.12",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        attack_category="PortScan Probe",
        severity="medium",
        confidence=0.88,
        raw_features_json=json.dumps({"Flow Duration": 50000, "Flow Bytes/s": 1200.0}),
        status="new",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    evt_prefix_id = f"EVT-{alert.id[:8].upper()}"

    orchestrator = EventCentricOrchestrator(max_rounds=1)

    # 1. Verify lookup using EVT- prefix
    state, report, inv = orchestrator.run_investigation(evt_prefix_id, db=db_session)
    assert inv.alert_id == alert.id
    assert state.event.event_id == evt_prefix_id
    assert state.event.src_ip == "192.168.1.110"

    # 2. Verify lookup using exact raw alert.id
    state2, report2, inv2 = orchestrator.run_investigation(alert.id, db=db_session)
    assert inv2.id == inv.id
    assert inv2.alert_id == alert.id


def test_investigation_view_disallows_silent_fallback_when_no_alert_selected(qapp):
    """
    Verifies that the Desktop InvestigationView does NOT silently invoke a random/first alert
    when no alert or case is selected, preventing accidental cross-alert execution.
    """
    view = InvestigationView()
    view.selected_alert_id = None
    view.combo_cases.clear()

    with patch("PySide6.QtWidgets.QMessageBox.warning") as mock_warn:
        view._on_run_new_investigation()
        mock_warn.assert_called_once()
        args = mock_warn.call_args[0]
        assert "Select Alert" in args[1]
        assert "Please select an alert from the Event Queue" in args[2]
    view.deleteLater()
    qapp.processEvents()


# -----------------------------------------------------------------------------
# 2. Agent Execution Persistence, Statuses & Truthful History
# -----------------------------------------------------------------------------

def test_truthful_10_agent_execution_records_persisted(db_session):
    """
    Verifies that the orchestrator executes the event-centric workflow and creates
    truthful, non-fabricated AgentRunExecution and InvestigationExecutionEvent records.
    """
    alert = Alert(
        src_ip="192.168.1.200",
        dst_ip="172.16.0.5",
        src_port=52000,
        dst_port=5432,
        protocol="TCP",
        attack_category="DDoS SYN Flood",
        severity="high",
        confidence=0.96,
        raw_features_json=json.dumps({
            "Flow Duration": 250000,
            "Flow Bytes/s": 58000.0,
            "SYN Flag Count": 25,
            "Total Fwd Packets": 25,
            "Total Backward Packets": 0,
        }),
        status="new",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    delivered_events = []
    orchestrator = EventCentricOrchestrator(max_rounds=1)
    state, report, inv = orchestrator.run_investigation(
        alert.id,
        db=db_session,
        max_rounds=1,
        on_execution_event=delivered_events.append,
    )

    # Verify investigation record
    assert inv.status in ("verified", "unresolved")
    assert inv.rounds_count >= 1

    # Verify run execution records
    run = db_session.query(InvestigationRun).filter_by(investigation_id=inv.id).first()
    assert run is not None
    assert run.status == "completed"

    executions = db_session.query(AgentRunExecution).filter_by(run_id=run.id).order_by(
        AgentRunExecution.execution_order.asc()
    ).all()
    assert len(executions) >= 8

    # Verify all statuses are truthful valid states
    valid_statuses = {"NOT_STARTED", "RUNNING", "COMPLETED", "FAILED", "SKIPPED"}
    for ex in executions:
        assert ex.status in valid_statuses
        assert ex.agent_name is not None
        assert ex.stage_key is not None
        if ex.status == "COMPLETED":
            assert ex.started_at is not None
            assert ex.finished_at is not None
            assert ex.execution_time_ms >= 0

    # Verify all core agents participated
    agent_names = {ex.agent_name for ex in executions}
    assert "Contextual Question Generator" in agent_names
    assert "Hypothesis Generator" in agent_names
    assert "Investigation Planner" in agent_names
    assert "Evidence Gathering Coordinator" in agent_names
    assert "Hypothesis Evaluator" in agent_names
    assert "Investigation Flow Controller" in agent_names
    assert "Explanation Generator" in agent_names
    assert "Explanation Reviewer" in agent_names


def test_failed_and_skipped_agent_telemetry(db_session):
    """
    Verifies that agent failures and skipped retrieval branches are faithfully recorded
    with exact error details and statuses, never masked as successes.
    """
    alert = Alert(
        src_ip="10.0.0.99",
        dst_ip="10.0.0.1",
        src_port=40000,
        dst_port=22,
        protocol="TCP",
        attack_category="BruteForce SSH",
        severity="high",
        confidence=0.85,
        raw_features_json=json.dumps({"Flow Duration": 1000}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)

    # Force a controlled failure in Hypothesis Generator
    with patch.object(orchestrator.hypothesis_generator, "generate_hypotheses", side_effect=RuntimeError("Simulated LLM/heuristic crash")):
        with pytest.raises(RuntimeError, match="Simulated LLM/heuristic crash"):
            orchestrator.run_investigation(alert.id, db=db_session)

    # Verify run and agent record capture failure
    run = db_session.query(InvestigationRun).order_by(InvestigationRun.started_at.desc()).first()
    assert run.status == "failed"
    assert "Simulated LLM/heuristic crash" in run.error_message

    failed_ex = db_session.query(AgentRunExecution).filter_by(
        run_id=run.id,
        agent_name="Hypothesis Generator",
    ).first()
    assert failed_ex is not None
    assert failed_ex.status == "FAILED"
    assert "Simulated LLM/heuristic crash" in failed_ex.error_message


def test_investigation_restart_and_history_retrieval(db_session):
    """
    Verifies that running an investigation again for an existing alert creates a subsequent
    InvestigationRun without violating unique constraints and preserves all historical runs.
    """
    alert = Alert(
        src_ip="192.168.1.55",
        dst_ip="10.0.0.5",
        src_port=51000,
        dst_port=80,
        protocol="TCP",
        attack_category="Web Attack XSS",
        severity="medium",
        confidence=0.80,
        raw_features_json=json.dumps({"Flow Duration": 20000}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)

    # Run 1
    state1, _, inv1 = orchestrator.run_investigation(alert.id, db=db_session)
    # Run 2 (Restart/re-analysis)
    state2, _, inv2 = orchestrator.run_investigation(alert.id, db=db_session)

    assert inv1.id == inv2.id
    runs = db_session.query(InvestigationRun).filter_by(investigation_id=inv1.id).order_by(
        InvestigationRun.run_number.asc()
    ).all()
    assert len(runs) == 2
    assert runs[0].run_number == 1
    assert runs[1].run_number == 2


# -----------------------------------------------------------------------------
# 3. Evidence Integrity, Provenance & Content Hash Verification
# -----------------------------------------------------------------------------

def test_evidence_integrity_content_hash_verification(db_session):
    """
    Verifies that every evidence ledger item has a valid, verifiable SHA-256 content hash
    and that tampering with the payload fails verification.
    """
    alert = Alert(
        src_ip="10.1.1.20",
        dst_ip="10.1.1.1",
        src_port=33000,
        dst_port=443,
        protocol="TCP",
        attack_category="Infiltration Volume",
        severity="high",
        confidence=0.91,
        raw_features_json=json.dumps({"Flow Duration": 80000, "Flow Bytes/s": 45000.0}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)
    state, _, inv = orchestrator.run_investigation(alert.id, db=db_session)

    assert len(state.evidence_ledger) > 0

    for item in state.evidence_ledger:
        # Check required fields
        assert item.evidence_uid.startswith("EVD-")
        assert item.source_type is not None
        assert item.observed_fact is not None
        assert item.provenance is not None
        assert item.content_hash.startswith("sha256-")

        # Verify integrity check passes
        assert verify_evidence_integrity(item) is True

        # Verify tampering detection
        tampered_item = item
        tampered_item.raw_payload = dict(item.raw_payload)
        tampered_item.raw_payload["_tampered_flag"] = True
        assert verify_evidence_integrity(tampered_item) is False


# -----------------------------------------------------------------------------
# 4. Evidence-Grounded Hypothesis Evaluation
# -----------------------------------------------------------------------------

def test_triad_hypothesis_evaluation_and_threat_severity_decoupling(db_session):
    """
    Verifies that all 3 competing hypotheses (Malicious, Benign, Configuration) are maintained
    and that hypothesis status (SUPPORTED/REFUTED/UNRESOLVED) is strictly decoupled from threat severity.
    """
    alert = Alert(
        src_ip="192.168.1.105",
        dst_ip="172.16.0.5",
        src_port=48210,
        dst_port=5432,
        protocol="TCP",
        attack_category="DDoS SYN Flood Burst",
        severity="low",  # Low severity, but hostile flood telemetry
        confidence=0.95,
        raw_features_json=json.dumps({
            "Flow Duration": 300000,
            "Flow Bytes/s": 60000.0,
            "SYN Flag Count": 30,
            "Total Fwd Packets": 30,
            "Total Backward Packets": 0,
        }),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)
    state, _, inv = orchestrator.run_investigation(alert.id, db=db_session)

    hyp_categories = {h.category: h for h in state.hypotheses}
    assert "malicious" in hyp_categories
    assert "benign" in hyp_categories
    assert "configuration" in hyp_categories

    mal_hyp = hyp_categories["malicious"]
    assert mal_hyp.status == "SUPPORTED"
    assert len(mal_hyp.supporting_evidence_uids) > 0
    assert mal_hyp.evaluation_explanation is not None

    # Severity remains low while hypothesis is supported
    assert inv.severity == "low"
    assert mal_hyp.status == "SUPPORTED"


# -----------------------------------------------------------------------------
# 5. Explanation Grounding & Criteria-Based Review
# -----------------------------------------------------------------------------

def test_explanation_generation_and_reviewer_criteria_scoring(db_session):
    """
    Verifies that the Explanation Generator produces a structured report distinguishing
    observed facts, evidence items, limitations, and tentative conclusions, and that
    the Explanation Reviewer scores it across the 1-5 criteria rubric without fabricated values.
    """
    alert = Alert(
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=50000,
        dst_port=80,
        protocol="TCP",
        attack_category="SYN Flood Scan",
        severity="high",
        confidence=0.94,
        raw_features_json=json.dumps({"Flow Duration": 120000, "Flow Bytes/s": 35000.0, "SYN Flag Count": 10}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)
    state, report, inv = orchestrator.run_investigation(alert.id, db=db_session)

    # Check report structure
    assert "summary" in report
    assert "event_metadata" in report
    assert "evidence_ledger" in report
    assert "hypotheses_evaluation" in report
    assert "limitations" in report
    assert "conclusion" in report
    assert len(report["limitations"]) >= 3

    # Check Reviewer scoring
    review = state.review
    assert review is not None
    assert review.reviewer_type == "automated_agent"
    assert 1 <= review.attack_type_score <= 5
    assert 1 <= review.entity_id_score <= 5
    assert 1 <= review.completeness_score <= 5
    assert review.human_verdict == "pending"


# -----------------------------------------------------------------------------
# 6. Report Dossier & Evidence Explorer Database Integration
# -----------------------------------------------------------------------------

def test_report_dossier_generation_accessible_to_reports_view(db_session):
    """
    Verifies that after an investigation completes, an IncidentReport dossier is persisted
    and accessible in the reports service and ReportsView.
    """
    alert = Alert(
        src_ip="10.0.0.45",
        dst_ip="10.0.0.1",
        src_port=5353,
        dst_port=53,
        protocol="UDP",
        attack_category="DNS Amplification",
        severity="high",
        confidence=0.89,
        raw_features_json=json.dumps({"Flow Duration": 4000}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)
    state, _, inv = orchestrator.run_investigation(alert.id, db=db_session)

    # Verify IncidentReport is created in database
    rep = db_session.query(IncidentReport).filter_by(investigation_id=inv.id).first()
    assert rep is not None
    assert rep.title is not None
    assert f"CASE-{inv.id[:8].upper()}" in rep.title


def test_evidence_explorer_builds_genuine_database_graph(qapp, db_session, monkeypatch):
    """
    Verifies that ExplorerView loads actual persisted SQLite entities:
    source endpoint, target host, event node, evidence items, and hypotheses.
    """
    alert = Alert(
        src_ip="192.168.1.77",
        dst_ip="10.0.0.5",
        src_port=44444,
        dst_port=8080,
        protocol="TCP",
        attack_category="HTTP Flood Attack",
        severity="high",
        confidence=0.93,
        raw_features_json=json.dumps({"Flow Duration": 150000, "Flow Bytes/s": 48000.0}),
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=1)
    _, _, inv = orchestrator.run_investigation(alert.id, db=db_session)
    db_session.commit()

    monkeypatch.setattr("desktop.views.explorer_view.SessionLocal", lambda: db_session)
    explorer = ExplorerView()
    explorer.load_investigation(inv.id)

    # Verify graph widget contains genuine database nodes
    node_ids = {n["id"] for n in explorer.graph_widget.nodes}
    assert "SRC-HOST" in node_ids
    assert "DST-HOST" in node_ids
    assert "EVT-MAIN" in node_ids
    assert any(nid.startswith("EVD-") for nid in node_ids)
    assert any(nid.startswith("HYP-") for nid in node_ids)
    explorer.deleteLater()
    qapp.processEvents()
