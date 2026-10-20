import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, Text, DateTime, ForeignKey
)
from sqlalchemy.orm import relationship
from app.database.base import Base


def generate_uuid() -> str:
    return str(uuid.uuid4())


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Dataset(Base):
    __tablename__ = "datasets"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    name = Column(String(255), nullable=False)
    filename = Column(String(255), nullable=False)
    file_path = Column(String(512), nullable=False)
    file_size_bytes = Column(Integer, nullable=False, default=0)
    row_count = Column(Integer, default=0)
    column_count = Column(Integer, default=0)
    columns_json = Column(Text, default="[]")
    data_types_json = Column(Text, default="{}")
    missing_values_json = Column(Text, default="{}")
    duplicate_count = Column(Integer, default=0)
    target_column = Column(String(128), nullable=True)
    label_distribution_json = Column(Text, default="{}")
    status = Column(String(32), default="pending")  # pending, ready, error
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)

    jobs = relationship("DatasetJob", back_populates="dataset", cascade="all, delete-orphan")
    models = relationship("ModelVersion", back_populates="dataset")


class DatasetJob(Base):
    __tablename__ = "dataset_jobs"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    dataset_id = Column(String(36), ForeignKey("datasets.id"), nullable=False)
    job_type = Column(String(64), nullable=False)  # validation, statistics, profiling
    status = Column(String(32), default="queued")  # queued, processing, completed, failed
    progress = Column(Float, default=0.0)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    finished_at = Column(DateTime, nullable=True)

    dataset = relationship("Dataset", back_populates="jobs")


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    name = Column(String(255), nullable=False)
    algorithm = Column(String(64), nullable=False)  # random_forest, logistic_regression
    dataset_id = Column(String(36), ForeignKey("datasets.id"), nullable=False)
    feature_columns_json = Column(Text, default="[]")
    target_column = Column(String(128), nullable=False)
    target_classes_json = Column(Text, default="[]")
    hyperparams_json = Column(Text, default="{}")
    artifact_path = Column(String(512), nullable=True)
    preprocessor_path = Column(String(512), nullable=True)
    status = Column(String(32), default="training")  # training, ready, failed
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    dataset = relationship("Dataset", back_populates="models")
    evaluations = relationship("ModelEvaluation", back_populates="model", cascade="all, delete-orphan")


class ModelEvaluation(Base):
    __tablename__ = "model_evaluations"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    model_id = Column(String(36), ForeignKey("model_versions.id"), nullable=False)
    test_samples_count = Column(Integer, nullable=False, default=0)
    accuracy = Column(Float, nullable=False, default=0.0)
    precision_macro = Column(Float, nullable=False, default=0.0)
    recall_macro = Column(Float, nullable=False, default=0.0)
    f1_macro = Column(Float, nullable=False, default=0.0)
    false_positive_rate = Column(Float, nullable=False, default=0.0)
    confusion_matrix_json = Column(Text, default="[]")
    classification_report_json = Column(Text, default="{}")
    created_at = Column(DateTime, default=utc_now)

    model = relationship("ModelVersion", back_populates="evaluations")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    source_dataset_id = Column(String(36), nullable=True)
    source_row_index = Column(Integer, nullable=True)
    timestamp = Column(DateTime, default=utc_now)
    src_ip = Column(String(64), default="0.0.0.0")
    dst_ip = Column(String(64), default="0.0.0.0")
    src_port = Column(Integer, default=0)
    dst_port = Column(Integer, default=0)
    protocol = Column(String(32), default="TCP")
    attack_category = Column(String(128), default="Suspicious Activity")
    severity = Column(String(32), default="medium")  # critical, high, medium, low
    confidence = Column(Float, default=0.0)
    raw_features_json = Column(Text, default="{}")
    status = Column(String(32), default="new")  # new, investigating, closed
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="alert", uselist=False)


class Investigation(Base):
    __tablename__ = "investigations"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    alert_id = Column(String(36), ForeignKey("alerts.id"), nullable=False, unique=True)
    status = Column(String(32), default="open")  # open, analyzing, verified, closed
    analyst_notes = Column(Text, nullable=True)
    summary = Column(Text, nullable=True)
    severity = Column(String(32), default="medium")
    rounds_count = Column(Integer, default=1)
    max_rounds = Column(Integer, default=2)
    termination_reason = Column(String(128), default="single_round_evaluation")
    human_review_status = Column(String(32), default="pending_review")  # pending_review, confirmed_incident, false_positive, dismissed
    human_reviewer_notes = Column(Text, nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)
    closed_at = Column(DateTime, nullable=True)

    alert = relationship("Alert", back_populates="investigation")
    evidence_records = relationship("EvidenceRecord", back_populates="investigation", cascade="all, delete-orphan")
    agent_executions = relationship("AgentExecution", back_populates="investigation", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="investigation", cascade="all, delete-orphan")
    report = relationship("IncidentReport", back_populates="investigation", uselist=False, cascade="all, delete-orphan")
    questions = relationship("InvestigativeQuestion", back_populates="investigation", cascade="all, delete-orphan")
    hypotheses = relationship("HypothesisRecord", back_populates="investigation", cascade="all, delete-orphan")
    plan_steps = relationship("InvestigationPlanStep", back_populates="investigation", cascade="all, delete-orphan")
    evidence_ledger = relationship("EvidenceLedgerEntry", back_populates="investigation", cascade="all, delete-orphan")
    reviews = relationship("ExplanationReviewRecord", back_populates="investigation", cascade="all, delete-orphan")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    evidence_uid = Column(String(64), nullable=False, unique=True)  # EVD-001, etc.
    source_dataset_id = Column(String(36), nullable=True)
    source_row_id = Column(String(64), nullable=True)
    timestamp = Column(DateTime, default=utc_now)
    field_references_json = Column(Text, default="{}")
    original_record_json = Column(Text, default="{}")
    content_hash = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="evidence_records")


class AgentExecution(Base):
    __tablename__ = "agent_executions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    agent_name = Column(String(64), nullable=False)
    status = Column(String(32), default="completed")  # running, completed, failed
    input_payload_json = Column(Text, default="{}")
    output_payload_json = Column(Text, default="{}")
    error_message = Column(Text, nullable=True)
    execution_time_ms = Column(Integer, default=0)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="agent_executions")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    finding_uid = Column(String(64), nullable=False)  # FND-001
    description = Column(Text, nullable=False)
    finding_type = Column(String(64), nullable=False)  # observed_fact, model_prediction, ai_interpretation, verified_conclusion
    supporting_evidence_uids_json = Column(Text, default="[]")
    confidence = Column(Float, nullable=True)
    verification_status = Column(String(32), default="verified")  # verified, unverified, contradicted, needs_review
    contradiction_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="findings")


class IncidentReport(Base):
    __tablename__ = "incident_reports"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, unique=True)
    title = Column(String(255), nullable=False)
    summary = Column(Text, nullable=False)
    severity = Column(String(32), nullable=False)
    evidence_summary_json = Column(Text, default="[]")
    timeline_json = Column(Text, default="[]")
    agent_findings_json = Column(Text, default="[]")
    limitations = Column(Text, nullable=True)
    recommendations_json = Column(Text, default="[]")
    json_path = Column(String(512), nullable=True)
    pdf_path = Column(String(512), nullable=True)
    status = Column(String(32), default="generated")
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="report")


class InvestigativeQuestion(Base):
    """
    Contextual questions generated by the Contextual Question Generator agent.
    """
    __tablename__ = "investigative_questions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    round_number = Column(Integer, default=1)
    question_uid = Column(String(64), nullable=False)  # QST-001
    question_text = Column(Text, nullable=False)
    missing_info_type = Column(String(64), nullable=True)  # e.g., volumetric_symmetry, host_role, auth_history
    hypothesis_uid = Column(String(64), nullable=True)  # Associated hypothesis if hypothesis-driven
    target_source = Column(String(64), default="traffic")  # traffic, topology, model, system_logs
    status = Column(String(32), default="pending")  # pending, executed, unanswered
    result_summary = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="questions")


class HypothesisRecord(Base):
    """
    Hypotheses formulated by the Hypothesis Generator agent and evaluated by Hypothesis Evaluator.
    """
    __tablename__ = "hypotheses"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    hypothesis_uid = Column(String(64), nullable=False)  # HYP-001
    category = Column(String(64), nullable=False)  # malicious, benign, configuration
    statement = Column(Text, nullable=False)
    rationale = Column(Text, nullable=False)
    status = Column(String(32), default="UNVERIFIED")  # UNVERIFIED, SUPPORTED, REFUTED, UNRESOLVED
    evaluation_explanation = Column(Text, nullable=True)
    supporting_evidence_uids_json = Column(Text, default="[]")
    contradicting_evidence_uids_json = Column(Text, default="[]")
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="hypotheses")


class InvestigationPlanStep(Base):
    """
    Targeted investigation plan steps linking hypotheses to evidence sources.
    """
    __tablename__ = "investigation_plan_steps"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    step_index = Column(Integer, default=0)
    hypothesis_uid = Column(String(64), nullable=True)
    question_uid = Column(String(64), nullable=True)
    target_source = Column(String(64), nullable=False)  # traffic_flow, topology, model
    planned_action = Column(Text, nullable=False)
    actual_result = Column(Text, nullable=True)
    status = Column(String(32), default="planned")  # planned, executed, failed, skipped
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="plan_steps")


class EvidenceLedgerEntry(Base):
    """
    Unified evidence ledger item with provenance, hypothesis association, and verification.
    """
    __tablename__ = "evidence_ledger_entries"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    evidence_uid = Column(String(64), nullable=False)  # EVD-001
    event_id = Column(String(64), nullable=False)
    source_type = Column(String(64), nullable=False)  # traffic_flow, topology_entity, model_prediction, system_log
    observed_fact = Column(Text, nullable=False)
    timestamp = Column(DateTime, default=utc_now)
    hypothesis_association = Column(String(64), nullable=True)  # HYP-001
    relation_type = Column(String(32), default="neutral")  # supporting, contradicting, neutral
    provenance = Column(String(255), nullable=False)  # e.g., "CSV Row 42 in sample_cicids2017.csv"
    verification_status = Column(String(32), default="verified")  # verified, unverified, contradicted
    raw_payload_json = Column(Text, default="{}")
    content_hash = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="evidence_ledger")


class ExplanationReviewRecord(Base):
    """
    Review record generated by the Explanation Reviewer agent or human expert.
    """
    __tablename__ = "explanation_reviews"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    reviewer_type = Column(String(32), default="automated_agent")  # automated_agent, human_expert
    attack_type_score = Column(Integer, nullable=True)  # 1 to 5
    entity_id_score = Column(Integer, nullable=True)  # 1 to 5
    completeness_score = Column(Integer, nullable=True)  # 1 to 5
    unsupported_claims_flagged_json = Column(Text, default="[]")
    limitations_noted = Column(Text, nullable=True)
    human_verdict = Column(String(32), default="pending")  # pending, confirmed_incident, false_positive, unresolved
    reviewer_notes = Column(Text, nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="reviews")


class NetworkEntity(Base):
    """
    Documented prototype of network entities in local SQLite store.
    Note: Prototype topology store, NOT an enterprise Neo4j graph database.
    """
    __tablename__ = "network_entities"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    ip_address = Column(String(64), nullable=False, unique=True)
    hostname = Column(String(128), nullable=True)
    subnet = Column(String(64), nullable=True)
    device_role = Column(String(64), default="workstation")  # workstation, web_server, database, firewall
    os_info = Column(String(128), nullable=True)
    criticality = Column(String(32), default="medium")  # high, medium, low
    created_at = Column(DateTime, default=utc_now)


class NetworkRelationship(Base):
    """
    Documented prototype of network relationships between entities.
    """
    __tablename__ = "network_relationships"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    src_ip = Column(String(64), nullable=False)
    dst_ip = Column(String(64), nullable=False)
    protocol = Column(String(32), default="TCP")
    port = Column(Integer, default=0)
    relation_type = Column(String(64), default="authorized_service")  # authorized_service, admin_channel, suspicious_probe
    created_at = Column(DateTime, default=utc_now)

