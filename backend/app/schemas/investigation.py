from datetime import datetime
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, ConfigDict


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


class InvestigationCreateRequest(BaseModel):
    alert_id: str
    analyst_notes: Optional[str] = None
