from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional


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


@dataclass
class EvaluationResultModel:
    hypothesis_uid: str
    status: str  # Strictly SUPPORTED, REFUTED, or UNRESOLVED
    explanation: str
    linked_evidence_uids: List[str] = field(default_factory=list)
    confidence: float = 0.5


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
    termination_reason: str = "running"
    is_complete: bool = False
    requires_human_review: bool = True
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
