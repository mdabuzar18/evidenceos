import json

from app.investigation.orchestrator import EventCentricOrchestrator
from app.models.entities import (
    AgentRunExecution,
    Alert,
    EvidenceRecord,
    EvidenceLedgerEntry,
    Finding,
    Investigation,
    InvestigationExecutionEvent,
    InvestigationRun,
)
from app.investigation.timeline import AttackTimelineService
from app.investigation.network import NetworkRelationshipService
from app.audit.service import AuditService
from datetime import datetime, timezone


def test_real_agent_transitions_are_persisted_and_replayable_across_runs(db_session):
    alert = Alert(
        src_ip="192.0.2.10",
        dst_ip="192.0.2.20",
        src_port=41000,
        dst_port=443,
        protocol="TCP",
        attack_category="Observed test classification",
        raw_features_json=json.dumps({"Flow Bytes/s": 42000, "Flow Duration": 8000}),
    )
    db_session.add(alert)
    db_session.flush()
    delivered = []
    runner = EventCentricOrchestrator(max_rounds=1)

    state, _report, investigation = runner.run_investigation(
        alert.id, db=db_session, max_rounds=1, on_execution_event=delivered.append
    )
    first_run = db_session.query(InvestigationRun).filter_by(
        investigation_id=investigation.id, run_number=1
    ).one()
    first_executions = db_session.query(AgentRunExecution).filter_by(run_id=first_run.id).all()
    first_events = db_session.query(InvestigationExecutionEvent).filter_by(run_id=first_run.id).order_by(
        InvestigationExecutionEvent.sequence
    ).all()

    assert state.is_complete
    assert first_run.status == "completed"
    assert first_executions
    assert all(row.status in {"COMPLETED", "FAILED", "SKIPPED"} for row in first_executions)
    assert {row.agent_name for row in first_executions} >= {
        "Contextual Question Generator",
        "Hypothesis Generator",
        "Investigation Planner",
        "Evidence Gathering Coordinator",
        "Hypothesis Evaluator",
        "Investigation Flow Controller",
        "Explanation Generator",
        "Explanation Reviewer",
    }
    assert first_events[0].event_type == "run_started"
    assert first_events[-1].event_type == "run_finished"
    assert [event.sequence for event in first_events] == list(range(1, len(first_events) + 1))
    assert [event["event_type"] for event in delivered][0] == "run_started"
    assert delivered[-1]["event_type"] == "run_finished"

    first_evidence = db_session.query(EvidenceRecord).filter_by(
        investigation_id=investigation.id
    ).all()
    first_uids = {row.evidence_uid for row in first_evidence}
    runner.run_investigation(alert.id, db=db_session, max_rounds=1)
    all_evidence = db_session.query(EvidenceRecord).filter_by(
        investigation_id=investigation.id
    ).all()
    assert len(all_evidence) > len(first_evidence)
    assert first_uids <= {row.evidence_uid for row in all_evidence}
    assert len({row.evidence_uid for row in all_evidence}) == len(all_evidence)
    valid, chain_errors = AuditService.verify_chain(db_session, investigation.id)
    assert valid, chain_errors
    runs = db_session.query(InvestigationRun).filter_by(investigation_id=investigation.id).order_by(
        InvestigationRun.run_number
    ).all()
    assert [run.run_number for run in runs] == [1, 2]
    assert db_session.query(AgentRunExecution).filter_by(run_id=first_run.id).count() == len(first_executions)
    assert db_session.query(InvestigationExecutionEvent).filter_by(run_id=first_run.id).count() == len(first_events)


def test_attack_timeline_correlates_shared_endpoints_and_keeps_truthful_chronology(db_session):
    base = datetime(2026, 10, 2, 10, 0, tzinfo=timezone.utc)
    alert = Alert(src_ip="198.51.100.4", dst_ip="203.0.113.8", timestamp=base,
                  attack_category="Observed anchor", raw_features_json="{}")
    correlated = Alert(src_ip="192.0.2.9", dst_ip="198.51.100.4",
                       timestamp=datetime(2026, 10, 2, 10, 5, tzinfo=timezone.utc),
                       attack_category="Observed related", raw_features_json="{}")
    unrelated = Alert(src_ip="192.0.2.44", dst_ip="203.0.113.77", timestamp=base,
                      attack_category="Unrelated", raw_features_json="{}")
    db_session.add_all([alert, correlated, unrelated])
    db_session.flush()
    investigation = Investigation(alert_id=alert.id)
    db_session.add(investigation)
    db_session.flush()
    db_session.add(EvidenceLedgerEntry(
        investigation_id=investigation.id, evidence_uid="EVD-TL-1", event_id=alert.id,
        source_type="traffic_flow", observed_fact="Persisted flow record",
        provenance="test fixture", raw_payload_json="{}",
    ))
    db_session.add(Finding(
        investigation_id=investigation.id, finding_uid="FND-TL-1",
        description="Interpretation with no event time", finding_type="ai_interpretation",
        supporting_evidence_uids_json='["EVD-TL-1"]',
    ))
    db_session.flush()

    timeline = AttackTimelineService.reconstruct(db_session, investigation.id)
    items = timeline["items"]
    alert_items = [item for item in items if item["kind"].endswith("event")]
    assert [item["record_id"] for item in alert_items] == [alert.id, correlated.id]
    assert all(item["causal_claim"] is False for item in items)
    assert alert_items[1]["correlation_basis"] == "Shares network endpoint(s): 198.51.100.4"
    assert not any(item["record_id"] == unrelated.id for item in items)
    interpretation = next(item for item in items if item["kind"] == "analyst_interpretation")
    assert interpretation["timestamp_missing"] is True
    assert timeline["causal_stages_inferred"] is False
    assert any(missing["record_id"] == interpretation["record_id"]
               for missing in timeline["missing_temporal_information"])


def test_network_relationships_use_actual_alert_direction_and_unknown_host_metadata(db_session):
    anchor = Alert(src_ip="192.0.2.80", dst_ip="198.51.100.18", src_port=53000,
                   dst_port=443, protocol="TCP", raw_features_json="{}")
    reverse = Alert(src_ip="198.51.100.18", dst_ip="192.0.2.80", src_port=443,
                    dst_port=53000, protocol="TCP", raw_features_json="{}")
    db_session.add_all([anchor, reverse])
    db_session.flush()
    investigation = Investigation(alert_id=anchor.id)
    db_session.add(investigation)
    db_session.flush()

    result = NetworkRelationshipService.for_investigation(db_session, investigation.id)
    assert not result["empty"]
    assert len(result["relationships"]) == 2
    directions = {(row["source_ip"], row["destination_ip"]) for row in result["relationships"]}
    assert directions == {("192.0.2.80", "198.51.100.18"), ("198.51.100.18", "192.0.2.80")}
    assert all(row["relationship_type"] == "observed_telemetry" for row in result["relationships"])
    assert all(row["related_event_count"] == 1 for row in result["relationships"])
    assert all(row["source_metadata"]["known"] is False for row in result["relationships"])
