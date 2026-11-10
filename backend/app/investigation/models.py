import json
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional


def canonicalize_payload(payload: Dict[str, Any]) -> bytes:
    """
    Deterministically serializes a payload dictionary according to canonical JSON principles
    (sorted keys, compact separators without whitespace, UTF-8 encoded).
    """
    if payload is None:
        payload = {}
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def compute_payload_hash(payload: Dict[str, Any]) -> str:
    """
    Computes a cryptographic SHA-256 digest over the canonicalized representation of a payload.
    Never returns arbitrary zero hashes.
    """
    canonical_bytes = canonicalize_payload(payload)
    return f"sha256-{hashlib.sha256(canonical_bytes).hexdigest()}"


def verify_evidence_integrity(item: "EvidenceItemModel") -> bool:
    """
    Verifies that the stored content_hash matches the recomputed canonical SHA-256 digest
    of the raw_payload.
    Note: Cryptographic hash proves payload integrity against tampering/corruption since capture;
    it does not independently guarantee the external provenance was authentic.
    """
    if not item.content_hash or not item.content_hash.startswith("sha256-"):
        return False
    expected_hash = compute_payload_hash(item.raw_payload)
    return item.content_hash == expected_hash


@dataclass
class InvestigationEvent:
    """
    Standardized event selected for investigation.
    Clearly distinguishes model prediction from empirical ground-truth label.
    Missing metadata is explicitly preserved (never fabricated).
    """
    event_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    timestamp: str
    raw_features: Dict[str, Any] = field(default_factory=dict)
    model_prediction: str = "Unknown"
    model_confidence: float = 0.0
    ground_truth_label: Optional[str] = None
    source_dataset: Optional[str] = None
    source_row_index: Optional[int] = None
    observed_domain: Optional[str] = None

    @property
    def has_known_ground_truth(self) -> bool:
        return self.ground_truth_label is not None and self.ground_truth_label.strip() != ""


@dataclass
class InvestigativeQuestionModel:
    question_uid: str  # e.g., QST-001
    round_number: int  # 1 or 2
    question_text: str
    missing_info_type: str  # volumetric_burst, reverse_symmetry, host_role, auth_logs, etc.
    target_source: str  # traffic, topology, model, logs
    status: str = "pending"  # pending, executed, unanswered
    result_summary: Optional[str] = None
    targeted_hypothesis_category: Optional[str] = None  # malicious, benign, configuration


@dataclass
class HypothesisModel:
    hypothesis_uid: str  # e.g., HYP-001
    category: str  # malicious, benign, configuration
    statement: str
    rationale: str
    status: str = "UNVERIFIED"  # UNVERIFIED, SUPPORTED, REFUTED, UNRESOLVED
    evaluation_explanation: Optional[str] = None
    supporting_evidence_uids: List[str] = field(default_factory=list)
    contradicting_evidence_uids: List[str] = field(default_factory=list)
    verification_criteria: List[str] = field(default_factory=list)
    confidence: float = 0.5
    confidence_breakdown: str = ""


@dataclass
class PlanStepModel:
    step_index: int
    hypothesis_uid: Optional[str]
    question_uid: Optional[str]
    target_source: str
    planned_action: str
    actual_result: Optional[str] = None
    status: str = "planned"  # planned, executed, failed, skipped


@dataclass
class EvidenceItemModel:
    evidence_uid: str  # e.g., EVD-001
    event_id: str
    source_type: str  # traffic_flow, topology_entity, model_prediction, system_log
    observed_fact: str
    timestamp: str
    hypothesis_association: Optional[str] = None
    relation_type: str = "neutral"  # supporting, contradicting, neutral
    provenance: str = "Unknown"  # e.g., "CSV Row 12 in sample_cicids2017.csv"
    verification_status: str = "verified"  # verified, unverified, contradicted
    raw_payload: Dict[str, Any] = field(default_factory=dict)
    content_hash: str = ""
    is_authenticated: bool = False  # Distinguishes retrieved unauthenticated vs verified authentic
    retrieval_timestamp: Optional[str] = None


@dataclass
class EvaluationResultModel:
    hypothesis_uid: str
    status: str  # Strictly SUPPORTED, REFUTED, or UNRESOLVED
    explanation: str
    linked_evidence_uids: List[str] = field(default_factory=list)
    confidence: float = 0.5
    confidence_breakdown: str = ""
    criteria_evaluated: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ReviewResultModel:
    reviewer_type: str  # automated_agent or human_expert
    attack_type_score: Optional[int] = None  # 1-5 rubric
    entity_id_score: Optional[int] = None  # 1-5 rubric
    completeness_score: Optional[int] = None  # 1-5 rubric
    unsupported_claims_flagged: List[str] = field(default_factory=list)
    limitations_noted: str = ""
    human_verdict: str = "pending"  # pending, confirmed_incident, false_positive, dismissed
    reviewer_notes: str = ""
    scoring_breakdown: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AdversarialDebateResultModel:
    leading_hypothesis_uid: str
    leading_category: str
    adversarial_critique: str
    counter_explanations: List[str] = field(default_factory=list)
    falsification_tests: List[str] = field(default_factory=list)
    residual_doubt_score: float = 0.20
    stress_test_passed: bool = True
    mitigating_factors: List[str] = field(default_factory=list)


@dataclass
class InvestigationState:
    event: InvestigationEvent
    investigation_id: str
    round_number: int = 1
    max_rounds: int = 2
    questions: List[InvestigativeQuestionModel] = field(default_factory=list)
    hypotheses: List[HypothesisModel] = field(default_factory=list)
    plan_steps: List[PlanStepModel] = field(default_factory=list)
    evidence_ledger: List[EvidenceItemModel] = field(default_factory=list)
    evaluations: List[EvaluationResultModel] = field(default_factory=list)
    review: Optional[ReviewResultModel] = None
    adversarial_debate: Optional[AdversarialDebateResultModel] = None
    termination_reason: str = "running"
    is_complete: bool = False
    requires_human_review: bool = True
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
