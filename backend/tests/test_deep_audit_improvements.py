import pytest
import json
import hashlib
from datetime import datetime, timezone
from sqlalchemy.orm import Session

from app.investigation.models import (
    InvestigationEvent,
    InvestigativeQuestionModel,
    HypothesisModel,
    PlanStepModel,
    EvidenceItemModel,
    EvaluationResultModel,
    ReviewResultModel,
    InvestigationState,
    canonicalize_payload,
    compute_payload_hash,
    verify_evidence_integrity,
)
from app.investigation.agents import (
    ContextualQuestionGenerator,
    HypothesisGenerator,
    InvestigationPlanner,
    TrafficEvidenceRetriever,
    TopologyEvidenceRetriever,
    EvidenceGatheringCoordinator,
    HypothesisEvaluator,
    InvestigationFlowController,
    ExplanationGenerator,
    ExplanationReviewer,
)
from app.investigation.orchestrator import EventCentricOrchestrator
from app.models.entities import (
    Alert,
    Investigation,
    NetworkEntity,
    NetworkRelationship,
)
from app.database.session import Base, engine, SessionLocal


@pytest.fixture
def clean_db():
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        # Seed prototype entities
        EventCentricOrchestrator.ensure_prototype_topology(db)
        yield db
    finally:
        db.close()


# =============================================================================
# 1. HYPOTHESIS EVALUATION TESTS
# =============================================================================

def test_hypothesis_evaluator_no_evidence():
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-TEST-01",
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-001",
            category="malicious",
            statement="SYN flood assault",
            rationale="Initial suspicion",
            status="UNVERIFIED",
        )
    ]
    # Completely empty ledger
    results = evaluator.evaluate_hypotheses(hyps, [], event)
    assert len(results) == 1
    assert results[0].status == "UNRESOLVED"
    assert "Absence of supporting records is treated as UNRESOLVED" in results[0].explanation


def test_hypothesis_evaluator_only_neutral_empty_evidence():
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-TEST-02",
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-001",
            category="malicious",
            statement="Malicious intrusion",
            rationale="Initial",
            status="UNVERIFIED",
        )
    ]
    neutral_ledger = [
        EvidenceItemModel(
            evidence_uid="EVD-001",
            event_id="EVT-TEST-02",
            source_type="traffic_flow",
            observed_fact="No matching evidence found in available flow records.",
            timestamp="2026-11-02T12:00:00Z",
            hypothesis_association="HYP-001",
            relation_type="neutral",
            verification_status="unverified",
        )
    ]
    results = evaluator.evaluate_hypotheses(hyps, neutral_ledger, event)
    assert results[0].status == "UNRESOLVED"
    assert hyps[0].status == "UNRESOLVED"


def test_hypothesis_evaluator_valid_malicious_indicators():
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-TEST-03",
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        model_prediction="DDoS Volumetric",
        model_confidence=0.92,
        raw_features={
            "Flow Duration": 150000,
            "Flow Bytes/s": 85000.0,
            "SYN Flag Count": 8,
            "Total Fwd Packets": 120,
            "Total Backward Packets": 0,
        },
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-001",
            category="malicious",
            statement="Volumetric attack attempt",
            rationale="Detector score",
            status="UNVERIFIED",
        )
    ]
    flow_ev = EvidenceItemModel(
        evidence_uid="EVD-001",
        event_id="EVT-TEST-03",
        source_type="traffic_flow",
        observed_fact="Flow Bytes/s=85000, SYN Flag=8, FwdPkts=120, BwdPkts=0",
        timestamp="2026-11-02T12:00:00Z",
        hypothesis_association="HYP-001",
        relation_type="supporting",
        verification_status="verified",
        raw_payload=event.raw_features,
        content_hash=compute_payload_hash(event.raw_features),
    )
    results = evaluator.evaluate_hypotheses(hyps, [flow_ev], event)
    assert results[0].status == "SUPPORTED"
    assert hyps[0].status == "SUPPORTED"
    assert results[0].confidence >= 0.70
    assert "positive empirical signals present" in results[0].confidence_breakdown


def test_hypothesis_evaluator_benign_device_registered_without_authorization():
    """
    CRITICAL RULE: A registered IP address alone must NEVER establish that traffic is authorized!
    """
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-TEST-04",
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-002",
            category="benign",
            statement="Authorized administrative access",
            rationale="Destination is firewall",
            status="UNVERIFIED",
        )
    ]
    # Topology record confirms host role, but authorization policy is absent / unverified
    top_ev = EvidenceItemModel(
        evidence_uid="EVD-001",
        event_id="EVT-TEST-04",
        source_type="topology_entity",
        observed_fact="Destination 10.0.0.1 cataloged as perimeter_firewall",
        timestamp="2026-11-02T12:00:00Z",
        hypothesis_association="HYP-002",
        relation_type="neutral",
        verification_status="verified",
        raw_payload={"ip": "10.0.0.1", "role": "perimeter_firewall"},
    )
    results = evaluator.evaluate_hypotheses(hyps, [top_ev], event)
    # Must be UNRESOLVED, NEVER SUPPORTED!
    assert results[0].status == "UNRESOLVED"
    assert hyps[0].status == "UNRESOLVED"
    assert "NO documented authorization policy exists" in results[0].explanation


def test_hypothesis_evaluator_benign_with_explicit_authorization():
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-TEST-05",
        src_ip="192.168.1.105",
        dst_ip="172.16.0.5",
        src_port=52100,
        dst_port=5432,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={"Flow Bytes/s": 4500.0, "Total Fwd Packets": 12, "Total Backward Packets": 10},
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-002",
            category="benign",
            statement="Authorized database query",
            rationale="Role check",
            status="UNVERIFIED",
        )
    ]
    auth_ev = EvidenceItemModel(
        evidence_uid="EVD-001",
        event_id="EVT-TEST-05",
        source_type="authorization_profile",
        observed_fact="Documented authorized communication policy exists: 'authorized_service' for 192.168.1.105 -> 172.16.0.5:5432 (TCP)",
        timestamp="2026-11-02T12:00:00Z",
        hypothesis_association="HYP-002",
        relation_type="supporting",
        verification_status="verified",
        raw_payload={"relation_type": "authorized_service"},
    )
    results = evaluator.evaluate_hypotheses(hyps, [auth_ev], event)
    assert results[0].status == "SUPPORTED"
    assert hyps[0].status == "SUPPORTED"


def test_hypothesis_evaluator_configuration_indicators():
    evaluator = HypothesisEvaluator()
    event = InvestigationEvent(
        event_id="EVT-TEST-06",
        src_ip="192.168.1.100",
        dst_ip="10.0.0.1",
        src_port=49152,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={
            "Flow Duration": 450,  # microflow timeout
            "RST Flag Count": 4,   # TCP reset burst
            "Total Fwd Packets": 10,
            "Total Backward Packets": 0, # zero return packets
        },
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-003",
            category="configuration",
            statement="Configuration drop or keepalive timeout",
            rationale="Flags",
            status="UNVERIFIED",
        )
    ]
    diag_ev = EvidenceItemModel(
        evidence_uid="EVD-001",
        event_id="EVT-TEST-06",
        source_type="protocol_diagnostics",
        observed_fact="Protocol diagnostics: RST=4, Fwd=10, Bwd=0, Dur=450 us",
        timestamp="2026-11-02T12:00:00Z",
        hypothesis_association="HYP-003",
        relation_type="supporting",
        verification_status="verified",
        raw_payload=event.raw_features,
    )
    results = evaluator.evaluate_hypotheses(hyps, [diag_ev], event)
    assert results[0].status == "SUPPORTED"
    assert hyps[0].status == "SUPPORTED"


def test_hypothesis_evaluator_explicit_contradictory_evidence_refutes():
    evaluator = HypothesisEvaluator()
    # Scenario: Traffic is verified authorized baseline, contradicting malicious attack hypothesis
    event = InvestigationEvent(
        event_id="EVT-TEST-07",
        src_ip="192.168.1.105",
        dst_ip="172.16.0.5",
        src_port=52100,
        dst_port=5432,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={"Flow Bytes/s": 1200.0, "Total Fwd Packets": 8, "Total Backward Packets": 8, "SYN Flag Count": 1},
    )
    hyps = [
        HypothesisModel(
            hypothesis_uid="HYP-001",
            category="malicious",
            statement="Database brute force attack",
            rationale="Prediction",
            status="UNVERIFIED",
        )
    ]
    auth_ev = EvidenceItemModel(
        evidence_uid="EVD-001",
        event_id="EVT-TEST-07",
        source_type="authorization_profile",
        observed_fact="Documented authorized communication policy exists: 'authorized_service'",
        timestamp="2026-11-02T12:00:00Z",
        hypothesis_association="HYP-001",
        relation_type="supporting",
        verification_status="verified",
        raw_payload={"relation_type": "authorized_service"},
    )
    results = evaluator.evaluate_hypotheses(hyps, [auth_ev], event)
    assert results[0].status == "REFUTED"
    assert hyps[0].status == "REFUTED"


# =============================================================================
# 2. EVIDENCE INTEGRITY & PROVENANCE TESTS
# =============================================================================

def test_canonical_json_and_sha256_reproducibility():
    payload_a = {"b_field": 100, "a_field": "test", "c_list": [1, 2, 3]}
    payload_b = {"a_field": "test", "c_list": [1, 2, 3], "b_field": 100}

    # Different key insertion orders produce identical canonical byte representations
    bytes_a = canonicalize_payload(payload_a)
    bytes_b = canonicalize_payload(payload_b)
    assert bytes_a == bytes_b

    hash_a = compute_payload_hash(payload_a)
    hash_b = compute_payload_hash(payload_b)
    assert hash_a == hash_b
    assert hash_a.startswith("sha256-")
    assert "0000000000000000000000000000000000000000000000000000000000000000" not in hash_a


def test_verify_evidence_integrity_detects_payload_tampering():
    raw = {"flow_id": 999, "bytes": 5000}
    correct_hash = compute_payload_hash(raw)

    valid_item = EvidenceItemModel(
        evidence_uid="EVD-101",
        event_id="EVT-101",
        source_type="traffic_flow",
        observed_fact="Original flow data",
        timestamp="2026-11-02T12:00:00Z",
        raw_payload=raw,
        content_hash=correct_hash,
    )
    assert verify_evidence_integrity(valid_item) is True

    # Simulate in-memory tampering or corrupted payload
    tampered_item = EvidenceItemModel(
        evidence_uid="EVD-101",
        event_id="EVT-101",
        source_type="traffic_flow",
        observed_fact="Original flow data",
        timestamp="2026-11-02T12:00:00Z",
        raw_payload={"flow_id": 999, "bytes": 9999999},  # Tampered bytes!
        content_hash=correct_hash,
    )
    assert verify_evidence_integrity(tampered_item) is False


def test_evidence_deduplication_in_coordinator():
    coordinator = EvidenceGatheringCoordinator()
    event = InvestigationEvent(
        event_id="EVT-DEDUP",
        src_ip="192.168.1.50",
        dst_ip="10.0.0.1",
        src_port=50000,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
        raw_features={"Flow Duration": 5000, "Flow Bytes/s": 1000.0},
    )
    # Plan with 2 steps that query the same traffic source
    steps = [
        PlanStepModel(1, "HYP-001", "QST-001", "traffic_flow", "Query traffic for HYP-001"),
        PlanStepModel(2, "HYP-002", "QST-002", "traffic_flow", "Query traffic for HYP-002"),
    ]
    items, updated_steps = coordinator.execute_plan(event, steps, [])
    # Only 1 unique evidence item should be created; second step reuses it
    assert len(items) == 1
    assert updated_steps[0].status == "executed"
    assert updated_steps[1].status == "executed"
    assert "Reused existing evidence" in updated_steps[1].actual_result


# =============================================================================
# 3. INVESTIGATION PLANNING & SEMANTIC MAPPING TESTS
# =============================================================================

def test_investigation_planner_semantic_mapping():
    planner = InvestigationPlanner()
    hyps = [
        HypothesisModel("HYP-001", "malicious", "Attack", "Test"),
        HypothesisModel("HYP-002", "benign", "Admin task", "Test"),
        HypothesisModel("HYP-003", "configuration", "Timeout", "Test"),
    ]
    questions = [
        InvestigativeQuestionModel("QST-001", 1, "Traffic volume question", "volume", "traffic_flow", targeted_hypothesis_category="malicious"),
        InvestigativeQuestionModel("QST-002", 1, "Host role question", "topology", "topology", targeted_hypothesis_category="benign"),
        InvestigativeQuestionModel("QST-003", 1, "Protocol flags question", "flags", "traffic_flow", targeted_hypothesis_category="configuration"),
    ]
    steps = planner.plan_investigation(hyps, questions)

    # Malicious gets traffic_flow
    mal_steps = [s for s in steps if s.hypothesis_uid == "HYP-001"]
    assert len(mal_steps) == 1
    assert mal_steps[0].target_source == "traffic_flow"
    assert mal_steps[0].question_uid == "QST-001"

    # Benign gets both topology_entity AND authorization_profile
    ben_steps = [s for s in steps if s.hypothesis_uid == "HYP-002"]
    assert len(ben_steps) == 2
    sources = {s.target_source for s in ben_steps}
    assert "topology_entity" in sources
    assert "authorization_profile" in sources

    # Configuration gets protocol_diagnostics
    cfg_steps = [s for s in steps if s.hypothesis_uid == "HYP-003"]
    assert len(cfg_steps) == 1
    assert cfg_steps[0].target_source == "protocol_diagnostics"
    assert cfg_steps[0].question_uid == "QST-003"


# =============================================================================
# 4. EXPLANATION REVIEWER CRITERIA-BASED AUDIT TESTS
# =============================================================================

def test_explanation_reviewer_criteria_scoring():
    reviewer = ExplanationReviewer()
    event = InvestigationEvent(
        event_id="EVT-REV-01",
        src_ip="192.168.1.105",
        dst_ip="172.16.0.5",
        src_port=50000,
        dst_port=5432,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
    )
    state = InvestigationState(
        event=event,
        investigation_id="INV-REV-01",
        evidence_ledger=[
            EvidenceItemModel("EVD-001", "EVT-REV-01", "traffic_flow", "Flow observed", "2026-11-02T12:00:00Z"),
            EvidenceItemModel("EVD-002", "EVT-REV-01", "topology_entity", "Host role database", "2026-11-02T12:00:00Z"),
            EvidenceItemModel("EVD-003", "EVT-REV-01", "authorization_profile", "Documented authorized policy", "2026-11-02T12:00:00Z"),
        ],
        hypotheses=[
            HypothesisModel("HYP-001", "malicious", "Attack", "Test", status="UNRESOLVED"),
            HypothesisModel("HYP-002", "benign", "Authorized service", "Test", status="SUPPORTED", supporting_evidence_uids=["EVD-002", "EVD-003"]),
            HypothesisModel("HYP-003", "configuration", "Timeout", "Test", status="REFUTED"),
        ],
    )
    generator = ExplanationGenerator()
    report = generator.generate_report(state)
    review = reviewer.review_report(report, state)

    # Check that scores are integers in [1, 5]
    assert 1 <= review.attack_type_score <= 5
    assert 1 <= review.entity_id_score <= 5
    assert 1 <= review.completeness_score <= 5

    # Check scoring breakdown exists and provides rationales
    assert "attack_type_assessment" in review.scoring_breakdown
    assert "entity_and_authorization" in review.scoring_breakdown
    assert "investigation_completeness" in review.scoring_breakdown
    assert review.human_verdict == "pending"
    assert len(review.unsupported_claims_flagged) == 0


def test_explanation_reviewer_detects_conclusion_mismatch():
    reviewer = ExplanationReviewer()
    event = InvestigationEvent(
        event_id="EVT-REV-02",
        src_ip="192.168.1.1",
        dst_ip="10.0.0.1",
        src_port=10,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-02T12:00:00Z",
    )
    state = InvestigationState(
        event=event,
        investigation_id="INV-REV-02",
        evidence_ledger=[],
        hypotheses=[
            HypothesisModel("HYP-001", "malicious", "Assault", "Test", status="UNRESOLVED"),
        ],
    )
    # Malicious report claiming confirmed attack despite UNRESOLVED status
    bad_report = {
        "conclusion": "Host was confirmed compromised by foreign state adversary.",
    }
    review = reviewer.review_report(bad_report, state)
    assert any("Conclusion asserts definitive outcome" in flag for flag in review.unsupported_claims_flagged)


# =============================================================================
# 5. END-TO-END WORKFLOW INTEGRATION TESTS
# =============================================================================

def test_end_to_end_orchestrator_offline_execution(clean_db: Session):
    orchestrator = EventCentricOrchestrator(max_rounds=2)
    # Query or create an alert
    alert = clean_db.query(Alert).first()
    if not alert:
        alert = Alert(
            id="alert-deep-test-01",
            src_ip="192.168.1.105",
            dst_ip="10.0.0.1",
            src_port=48210,
            dst_port=80,
            protocol="TCP",
            severity="high",
            attack_category="DDoS Volumetric",
            confidence=0.88,
            raw_features_json=json.dumps({"Flow Duration": 120000, "Flow Bytes/s": 65000.0, "SYN Flag Count": 6}),
        )
        clean_db.add(alert)
        clean_db.commit()

    state, report, inv = orchestrator.run_investigation(alert.id, db=clean_db, max_rounds=2)

    assert state.is_complete is True
    assert inv.status in ("verified", "unresolved", "needs_review")
    assert len(state.hypotheses) == 3
    assert len(state.evidence_ledger) >= 2
    assert state.review is not None
    assert state.review.human_verdict == "pending"
    assert "limitations" in report
    assert len(report["limitations"]) >= 3
