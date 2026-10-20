from datetime import datetime
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, ConfigDict


class AlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    source_dataset_id: Optional[str] = None
    source_row_index: Optional[int] = None
    timestamp: datetime
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    attack_category: str
    severity: str
    confidence: float
    raw_features: Dict[str, Any] = {}
    status: str
    created_at: datetime


class AlertCreateRequest(BaseModel):
    source_dataset_id: Optional[str] = None
    source_row_index: Optional[int] = None
    src_ip: str
    dst_ip: str
    src_port: int = 0
    dst_port: int = 0
    protocol: str = "TCP"
    attack_category: str = "Suspicious Flow"
    severity: str = "medium"
    confidence: float = 0.5
    raw_features: Dict[str, Any] = {}
