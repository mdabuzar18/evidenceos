from datetime import datetime
from typing import Dict, Any
from pydantic import BaseModel, Field


class ServiceHealth(BaseModel):
    status: str = Field(..., json_schema_extra={"example": "healthy"})
    message: str = Field(..., json_schema_extra={"example": "Service operational"})
    details: Dict[str, Any] = Field(default_factory=dict)


class HealthResponse(BaseModel):
    status: str = "ok"
    project: str
    version: str
    timestamp: datetime
    database: ServiceHealth
    storage: ServiceHealth
    ai_service: ServiceHealth
    stats: Dict[str, int]
