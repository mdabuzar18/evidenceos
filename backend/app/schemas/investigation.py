from datetime import datetime
from typing import List, Dict, Any, Optional, Literal
from pydantic import BaseModel, ConfigDict, Field


class EvidenceRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    investigation_id: str
    evidence_uid: str
    source_dataset_id: Optional[str] = None
    source_row_id: Optional[str] = None
    timestamp: datetime
    field_references: Dict[str, Any] = {}
    original_record: Dict[str, Any] = {}
    content_hash: Optional[str] = None
    created_at: datetime


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    investigation_id: str
    finding_uid: str
    description: str
    finding_type: str
    supporting_evidence_uids: List[str] = []
    confidence: Optional[float] = None
    verification_status: str
    contradiction_notes: Optional[str] = None
    created_at: datetime


class AgentExecutionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    investigation_id: str
    agent_name: str
    status: str
    input_payload: Dict[str, Any] = {}
    output_payload: Dict[str, Any] = {}
    error_message: Optional[str] = None
    execution_time_ms: int
    created_at: datetime


class InvestigationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    alert_id: str
    status: str
    analyst_notes: Optional[str] = None
    summary: Optional[str] = None
    severity: str
    created_at: datetime
    updated_at: datetime
    closed_at: Optional[datetime] = None
    evidence_records: List[EvidenceRecordResponse] = []
    findings: List[FindingResponse] = []
    agent_executions: List[AgentExecutionResponse] = []
    review_actions: List[Dict[str, Any]] = Field(default_factory=list)


class InvestigationCreateRequest(BaseModel):
    alert_id: str
    analyst_notes: Optional[str] = None


class AnalystReviewActionCreate(BaseModel):
    verdict: Literal["confirmed_incident", "false_positive", "unresolved", "dismissed"]
    notes: Optional[str] = Field(None, max_length=10000)


class AnalystReviewActionResponse(BaseModel):
    id: str
    investigation_id: str
    actor: str
    previous_verdict: Optional[str] = None
    verdict: str
    notes: Optional[str] = None
    created_at: datetime
    event_hash: str


class CustodyActionCreate(BaseModel):
    action: Literal["received", "transferred", "examined", "exported", "integrity_verified"]
    details: Dict[str, Any] = Field(default_factory=dict)


class EvidenceArtifactResponse(BaseModel):
    id: str
    investigation_id: str
    evidence_uid: str
    artifact_type: str
    sha256: str
    byte_size: int
    media_type: str
    acquired_at: datetime


class AuditEventResponse(BaseModel):
    id: str
    sequence: int
    event_type: str
    subject_type: str
    subject_id: str
    actor: str
    occurred_at: datetime
    payload: Dict[str, Any]
    previous_event_hash: Optional[str] = None
    event_hash: str


class EvidenceCustodyResponse(BaseModel):
    artifact: EvidenceArtifactResponse
    events: List[AuditEventResponse] = Field(default_factory=list)
    chain_valid: bool
    chain_errors: List[str] = Field(default_factory=list)
    integrity_valid: bool


class InvestigationAuditResponse(BaseModel):
    investigation_id: str
    events: List[AuditEventResponse] = Field(default_factory=list)
    chain_valid: bool
    errors: List[str] = Field(default_factory=list)
