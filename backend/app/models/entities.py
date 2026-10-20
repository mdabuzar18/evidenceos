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
    created_at = Column(DateTime, default=utc_now)
    updated_at = Column(DateTime, default=utc_now, onupdate=utc_now)
    closed_at = Column(DateTime, nullable=True)

    alert = relationship("Alert", back_populates="investigation")
    evidence_records = relationship("EvidenceRecord", back_populates="investigation", cascade="all, delete-orphan")
    agent_executions = relationship("AgentExecution", back_populates="investigation", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="investigation", cascade="all, delete-orphan")
    report = relationship("IncidentReport", back_populates="investigation", uselist=False, cascade="all, delete-orphan")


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
