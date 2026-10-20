import json
import pytest
from datetime import datetime, timezone

from app.models.entities import Alert, Investigation, NetworkEntity
from app.investigation.models import (
    InvestigationEvent,
    InvestigationState,
    HypothesisModel,
    EvidenceItemModel,
)
from app.investigation.agents import (
    ContextualQuestionGenerator,
    HypothesisGenerator,
    InvestigationPlanner,
    TrafficEvidenceRetriever,
    TopologyEvidenceRetriever,
    HypothesisEvaluator,
    InvestigationFlowController,
    ExplanationGenerator,
    ExplanationReviewer,
)
from app.investigation.orchestrator import EventCentricOrchestrator


def test_contextual_question_generator_rounds():
    """
    Test 1: Contextual Question Generator produces exploratory questions
    in round 1 and hypothesis-focused refinement questions in round 2.
    """
    gen = ContextualQuestionGenerator()
    event = InvestigationEvent(
        event_id="EVT-001",
        src_ip="192.168.1.10",
        dst_ip="10.0.0.1",
        src_port=50123,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
        raw_features={"Flow Duration": 120000, "Flow Bytes/s": 45000.0},
    )

    # Round 1
    q_r1 = gen.generate_questions(event, round_number=1)
    assert len(q_r1) == 3
    assert any(q.missing_info_type == "volumetric_dynamics" for q in q_r1)
    assert any(q.missing_info_type == "host_role_and_topology" for q in q_r1)
    assert all(q.round_number == 1 for q in q_r1)

    # Round 2
    unresolved_hyp = [
        HypothesisModel(
            hypothesis_uid="HYP-002",
            category="benign",
            statement="Authorized backup process",
            rationale="Testing benign surge",
            status="UNRESOLVED",
        )
    ]
    q_r2 = gen.generate_questions(event, round_number=2, unresolved_hypotheses=unresolved_hyp)
    assert len(q_r2) == 1
    assert q_r2[0].round_number == 2
    assert "HYP-002" in q_r2[0].question_text


def test_hypothesis_generator_three_competing_hypotheses():
    """
    Test 2: Hypothesis Generator produces up to three plausible, competing
    hypotheses (malicious, benign, configuration), all labeled UNVERIFIED.
    """
    gen = HypothesisGenerator()
    event = InvestigationEvent(
        event_id="EVT-002",
        src_ip="192.168.1.50",
        dst_ip="172.16.0.5",
        src_port=44210,
        dst_port=5432,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
        model_prediction="Database Brute Force",
        model_confidence=0.91,
    )

    hyps = gen.generate_hypotheses(event)
    assert len(hyps) == 3
    categories = [h.category for h in hyps]
    assert "malicious" in categories
    assert "benign" in categories
    assert "configuration" in categories

    for h in hyps:
        assert h.status == "UNVERIFIED"
        assert h.rationale is not None and len(h.rationale) > 0


def test_traffic_retriever_genuine_vs_missing_data():
    """
    Test 3: Traffic Evidence Retriever extracts real metrics when present,
    and returns explicit 'No matching evidence found' without fabrication when empty.
    """
    retriever = TrafficEvidenceRetriever()

    # Event with real features
    event_with_data = InvestigationEvent(
        event_id="EVT-003A",
        src_ip="10.1.1.1",
        dst_ip="10.1.1.2",
        src_port=1234,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
        raw_features={"Flow Duration": 500000, "Flow Bytes/s": 75000.0, "SYN Flag Count": 2},
    )
    ev_item = retriever.retrieve_traffic_evidence(event_with_data, hypothesis_uid="HYP-001")
    assert ev_item.verification_status == "verified"
    assert "75000.0" in ev_item.observed_fact
    assert ev_item.content_hash.startswith("sha256-")

    # Event with empty features
    event_empty = InvestigationEvent(
        event_id="EVT-003B",
        src_ip="10.1.1.1",
        dst_ip="10.1.1.2",
        src_port=1234,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
        raw_features={},
    )
    ev_empty = retriever.retrieve_traffic_evidence(event_empty, hypothesis_uid="HYP-001")
    assert "No matching evidence found" in ev_empty.observed_fact
    assert ev_empty.verification_status == "unverified"


def test_topology_retriever_local_sqlite_queries(db_session):
    """
    Test 4: Topology Evidence Retriever queries local SQLite entities.
    Returns real registered device role; returns 'No matching evidence found' if unregistered.
    """
    retriever = TopologyEvidenceRetriever()

    # Seed registered entity
    entity = NetworkEntity(
        ip_address="10.0.0.50",
        hostname="web-app-01.internal",
        device_role="web_server",
        criticality="high",
    )
    db_session.add(entity)
    db_session.commit()

    # Query registered IP
    event_known = InvestigationEvent(
        event_id="EVT-004A",
        src_ip="192.168.1.10",
        dst_ip="10.0.0.50",
        src_port=1000,
        dst_port=443,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
    )
    ev_known = retriever.retrieve_topology_evidence(event_known, db_session=db_session)
    assert ev_known.verification_status == "verified"
    assert "web_server" in ev_known.observed_fact

    # Query unregistered IP
    event_unknown = InvestigationEvent(
        event_id="EVT-004B",
        src_ip="192.168.1.10",
        dst_ip="198.51.100.99",
        src_port=1000,
        dst_port=443,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
    )
    ev_unknown = retriever.retrieve_topology_evidence(event_unknown, db_session=db_session)
    assert "No matching evidence found" in ev_unknown.observed_fact
    assert ev_unknown.verification_status == "unverified"


def test_hypothesis_evaluator_unresolved_absence_of_evidence():
    """
    Test 5: Lack of evidence strictly results in UNRESOLVED, not REFUTED.
    """
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-005",
        src_ip="192.168.1.1",
        dst_ip="10.0.0.1",
        src_port=10,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
        model_prediction="SYN Flood",
        model_confidence=0.88,
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-001",
            category="malicious",
            statement="SYN Flood attack",
            rationale="Classifier score",
            status="UNVERIFIED",
        )
    ]
    # No matching evidence returned
    empty_ledger = [
        EvidenceItemModel(
            evidence_uid="EVD-001",
            event_id="EVT-005",
            source_type="traffic_flow",
            observed_fact="No matching evidence found in available flow records.",
            timestamp="2026-10-20T12:00:00Z",
            hypothesis_association="HYP-001",
            relation_type="neutral",
            provenance="Empty Store",
            verification_status="unverified",
        )
    ]

    results = evaluator.evaluate_hypotheses(hyps, empty_ledger, event)
    assert len(results) == 1
    assert results[0].status == "UNRESOLVED"
    assert "Absence of supporting records is treated as UNRESOLVED" in results[0].explanation


def test_investigation_flow_controller_bounded_loop():
    """
    Test 6: Bounded loop continues to round 2 when hypotheses are unresolved,
    and terminates when max_rounds is reached.
    """
    controller = InvestigationFlowController()
    event = InvestigationEvent(
        event_id="EVT-006",
        src_ip="192.168.1.1",
        dst_ip="10.0.0.1",
        src_port=10,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
    )
    state = InvestigationState(
        event=event,
        investigation_id="INV-006",
        round_number=1,
        max_rounds=2,
        hypotheses=[
            HypothesisModel(
                hypothesis_uid="HYP-001",
                category="malicious",
                statement="Malicious probe",
                rationale="Rationale",
                status="UNRESOLVED",
            )
        ],
    )

    # In round 1 with unresolved hypothesis -> continue to round 2
    should_cont, reason = controller.evaluate_loop_state(state)
    assert should_cont is True
    assert "refining_1_unresolved_hypotheses" in reason

    # At max rounds (round 2) -> terminate
    state.round_number = 2
    should_cont, reason = controller.evaluate_loop_state(state)
    assert should_cont is False
    assert "max_rounds_reached" in reason


def test_explanation_reviewer_flags_unsupported_citations():
    """
    Test 7: Explanation Reviewer detects and flags unsupported evidence citations.
    """
    reviewer = ExplanationReviewer()
    event = InvestigationEvent(
        event_id="EVT-007",
        src_ip="192.168.1.1",
        dst_ip="10.0.0.1",
        src_port=10,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-10-20T12:00:00Z",
    )
    state = InvestigationState(
        event=event,
        investigation_id="INV-007",
        round_number=1,
        evidence_ledger=[
            EvidenceItemModel(
                evidence_uid="EVD-001",
                event_id="EVT-007",
                source_type="traffic_flow",
                observed_fact="Verified flow record",
                timestamp="2026-10-20T12:00:00Z",
                provenance="Test",
            )
        ],
        hypotheses=[
            HypothesisModel(
                hypothesis_uid="HYP-001",
                category="malicious",
                statement="Test claim",
                rationale="Test",
                status="SUPPORTED",
                supporting_evidence_uids=["EVD-001", "EVD-999"],  # EVD-999 is fabricated/missing!
            )
        ],
    )

    report = {"conclusion": "Tentative conclusion"}
    review = reviewer.review_report(report, state)
    assert len(review.unsupported_claims_flagged) == 1
    assert "EVD-999" in review.unsupported_claims_flagged[0]


def test_event_centric_orchestrator_end_to_end(db_session):
    """
    Test 8: Full multi-round Event-Centric Investigation execution on an Alert.
    Verifies questions, hypotheses, plan steps, evidence ledger, and reviews are persisted in SQLite.
    """
    alert = Alert(
        src_ip="192.168.1.200",
        dst_ip="10.0.0.1",
        src_port=48900,
        dst_port=80,
        protocol="TCP",
        attack_category="DDoS Volumetric",
        severity="critical",
        confidence=0.95,
        raw_features_json=json.dumps({"Flow Duration": 400000, "Flow Bytes/s": 98000.0, "SYN Flag Count": 3}),
        status="new",
    )
    db_session.add(alert)
    db_session.commit()
    db_session.refresh(alert)

    orchestrator = EventCentricOrchestrator(max_rounds=2)
    state, report_data, inv = orchestrator.run_investigation(alert.id, db=db_session, max_rounds=2)

    assert state.is_complete is True
    assert inv.id == state.investigation_id
    assert inv.rounds_count >= 1
    assert inv.human_review_status == "pending_review"

    # Check child relationships loaded
    assert len(inv.questions) >= 3
    assert len(inv.hypotheses) == 3
    assert len(inv.plan_steps) >= 3
    assert len(inv.evidence_ledger) >= 1
    assert len(inv.reviews) == 1

    # Check that at least one hypothesis was evaluated to SUPPORTED or UNRESOLVED
    statuses = {h.status for h in inv.hypotheses}
    assert ("SUPPORTED" in statuses) or ("UNRESOLVED" in statuses)

    # Check report content
    assert "summary" in report_data
    assert "event_metadata" in report_data
    assert report_data["human_review_required"] is True
