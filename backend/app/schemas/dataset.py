from datetime import datetime
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, ConfigDict


class DatasetResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    filename: str
    file_size_bytes: int
    row_count: int
    column_count: int
    columns: List[str]
    data_types: Dict[str, str]
    missing_values: Dict[str, int]
    duplicate_count: int
    target_column: Optional[str] = None
    label_distribution: Dict[str, int] = Field(default_factory=dict)
    status: str
    error_message: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class DatasetPreviewResponse(BaseModel):
    dataset_id: str
    columns: List[str]
    preview_rows: List[Dict[str, Any]]
    total_rows: int


class DatasetTargetUpdateRequest(BaseModel):
    target_column: str


class SampleDatasetLoadRequest(BaseModel):
    sample_type: str = Field(..., description="'cicids2017' or 'unsw_nb15'")


class DatasetDeleteResponse(BaseModel):
    dataset_id: str
    message: str
    success: bool
