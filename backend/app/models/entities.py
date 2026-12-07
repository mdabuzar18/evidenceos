import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Integer, Float, Boolean, Text, DateTime, ForeignKey, UniqueConstraint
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
    is_synthetic = Column(Boolean, default=False, nullable=False)
    sha256_hash = Column(String(64), nullable=True)
    dataset_type = Column(String(64), default="unknown", nullable=False)
    adapter_id = Column(String(64), default="generic_tabular", nullable=False)
    adapter_version = Column(String(32), default="1.0.0", nullable=False)
    telemetry_type = Column(String(64), default="network_flow", nullable=False)
    feature_schema_hash = Column(String(64), nullable=True)
    provenance_json = Column(Text, default="{}")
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
    timestamp = Column(DateTime, default=utc_now, index=True)
    src_ip = Column(String(64), default="0.0.0.0")
    dst_ip = Column(String(64), default="0.0.0.0", index=True)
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
    review_actions = relationship("AnalystReviewAction", order_by="AnalystReviewAction.created_at")
    audit_events = relationship("InvestigationAuditEvent", order_by="InvestigationAuditEvent.sequence")
    evidence_artifacts = relationship("EvidenceArtifact")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"
    __table_args__ = (UniqueConstraint("investigation_id", "evidence_uid", name="uq_evidence_record_inv_uid"),)

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False)
    evidence_uid = Column(String(64), nullable=False, index=True)  # EVD-001, etc.
    source_dataset_id = Column(String(36), nullable=True)
    source_row_id = Column(String(64), nullable=True)
    timestamp = Column(DateTime, default=utc_now)
    field_references_json = Column(Text, default="{}")
    original_record_json = Column(Text, default="{}")
    content_hash = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", back_populates="evidence_records")


class InvestigationRun(Base):
    """One immutable-history execution attempt for an investigation."""
    __tablename__ = "investigation_runs"
    __table_args__ = (UniqueConstraint("investigation_id", "run_number", name="uq_investigation_run_number"),)

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    run_number = Column(Integer, nullable=False)
    status = Column(String(24), nullable=False, default="running")
    started_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    error_message = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    investigation = relationship("Investigation")
    executions = relationship("AgentRunExecution", back_populates="run", order_by="AgentRunExecution.execution_order")
    events = relationship("InvestigationExecutionEvent", back_populates="run", order_by="InvestigationExecutionEvent.sequence")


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


class AgentRunExecution(Base):
    """Structured per-run agent execution summary, separate from legacy execution rows."""
    __tablename__ = "agent_run_executions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    run_id = Column(String(36), ForeignKey("investigation_runs.id"), nullable=False, index=True)
    execution_order = Column(Integer, nullable=False)
    stage_key = Column(String(64), nullable=False)
    agent_name = Column(String(128), nullable=False)
    status = Column(String(24), nullable=False)
    input_payload_json = Column(Text, nullable=False, default="{}")
    output_payload_json = Column(Text, nullable=False, default="{}")
    error_message = Column(Text, nullable=True)
    execution_time_ms = Column(Integer, nullable=True)
    started_at = Column(DateTime(timezone=True), nullable=True)
    finished_at = Column(DateTime(timezone=True), nullable=True)
    output_reference = Column(String(255), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)

    investigation = relationship("Investigation")
    run = relationship("InvestigationRun", back_populates="executions")


class InvestigationExecutionEvent(Base):
    """Append-only event stream for genuine agent execution and deterministic replay."""
    __tablename__ = "investigation_execution_events"
    __table_args__ = (UniqueConstraint("run_id", "sequence", name="uq_run_execution_event_sequence"),)

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    run_id = Column(String(36), ForeignKey("investigation_runs.id"), nullable=False, index=True)
    execution_id = Column(String(36), ForeignKey("agent_run_executions.id"), nullable=True, index=True)
    sequence = Column(Integer, nullable=False)
    event_type = Column(String(32), nullable=False)
    stage_key = Column(String(64), nullable=False)
    agent_name = Column(String(128), nullable=True)
    status = Column(String(24), nullable=False)
    occurred_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    details_json = Column(Text, nullable=False, default="{}")
    output_reference = Column(String(255), nullable=True)
    error_message = Column(Text, nullable=True)

    run = relationship("InvestigationRun", back_populates="events")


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


class DomainReputationRecord(Base):
    """
    External URL/domain threat intelligence record (via Google Safe Browsing API v5).
    Persists inspected URL, normalized domain, threat categories, matched URLs,
    result state (KNOWN_THREAT, NO_MATCH_FOUND, UNKNOWN, etc.), and SHA-256 digests.
    """
    __tablename__ = "domain_reputation_records"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    url = Column(String(512), nullable=True)
    domain = Column(String(255), nullable=False, index=True)
    normalized_domain = Column(String(255), nullable=False, index=True)
    provider = Column(String(64), default="google_safe_browsing_v5")
    result_state = Column(String(64), default="UNKNOWN")  # KNOWN_THREAT, NO_MATCH_FOUND, UNKNOWN, etc.
    threat_types_json = Column(Text, default="[]")
    matched_urls_json = Column(Text, default="[]")
    cache_duration = Column(String(32), default="300s")
    trust_score = Column(Integer, nullable=True)  # Legacy / Optional
    risk_level = Column(String(32), default="unknown")  # high_risk, medium_risk, low_risk, unknown
    is_cached = Column(Boolean, default=False)
    freshness_state = Column(String(32), default="fresh")  # fresh, cached, stale, live_query, offline_cache, unavailable
    positive_factors_json = Column(Text, default="[]")
    negative_factors_json = Column(Text, default="[]")
    whois_info_json = Column(Text, default="{}")
    ssl_info_json = Column(Text, default="{}")
    hosting_info_json = Column(Text, default="{}")
    review_summary_json = Column(Text, default="{}")
    raw_response_json = Column(Text, default="{}")
    provider_scan_timestamp = Column(DateTime, nullable=True)
    retrieved_at = Column(DateTime, default=utc_now)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=True)
    analyst_notes = Column(Text, nullable=True)
    content_hash = Column(String(128), nullable=True)
    created_at = Column(DateTime, default=utc_now)

    investigation = relationship("Investigation", backref="domain_reputations")


class EvidenceArtifact(Base):
    """Immutable identity and digest for a persisted evidence record representation."""
    __tablename__ = "evidence_artifacts"
    __table_args__ = (UniqueConstraint("evidence_record_id", name="uq_artifact_evidence_record"),)

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    # Historical evidence rows may be regenerated by the legacy orchestrator.
    # Keep this immutable source identifier without an FK that would erase or block custody history.
    evidence_record_id = Column(String(36), nullable=False)
    evidence_uid = Column(String(64), nullable=False, index=True)
    artifact_type = Column(String(64), nullable=False, default="serialized_evidence_record")
    sha256 = Column(String(64), nullable=False)
    byte_size = Column(Integer, nullable=False)
    payload_snapshot_json = Column(Text, nullable=False)
    source_dataset_id = Column(String(36), nullable=True)
    source_row_id = Column(String(64), nullable=True)
    media_type = Column(String(128), nullable=False, default="application/json")
    acquired_at = Column(DateTime, nullable=False, default=utc_now)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class InvestigationAuditEvent(Base):
    """Append-only, per-investigation hash chain for custody and analyst actions."""
    __tablename__ = "investigation_audit_events"
    __table_args__ = (
        UniqueConstraint("investigation_id", "sequence", name="uq_audit_investigation_sequence"),
    )

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    sequence = Column(Integer, nullable=False)
    event_type = Column(String(64), nullable=False)
    subject_type = Column(String(64), nullable=False)
    subject_id = Column(String(64), nullable=False)
    actor = Column(String(128), nullable=False)
    occurred_at = Column(DateTime, nullable=False, default=utc_now)
    payload_json = Column(Text, nullable=False, default="{}")
    previous_event_hash = Column(String(72), nullable=True)
    event_hash = Column(String(72), nullable=False, unique=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)


class AnalystReviewAction(Base):
    """One immutable human decision; Investigation fields remain the current-state projection."""
    __tablename__ = "analyst_review_actions"

    id = Column(String(36), primary_key=True, default=generate_uuid)
    investigation_id = Column(String(36), ForeignKey("investigations.id"), nullable=False, index=True)
    audit_event_id = Column(String(36), ForeignKey("investigation_audit_events.id"), nullable=False, unique=True)
    previous_verdict = Column(String(32), nullable=True)
    verdict = Column(String(32), nullable=False)
    notes = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utc_now)
    audit_event = relationship("InvestigationAuditEvent")

