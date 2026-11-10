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
    is_synthetic: bool = False
    sha256_hash: Optional[str] = None
    dataset_type: str = "unknown"
    adapter_id: str = "generic_tabular"
    adapter_version: str = "1.0.0"
    telemetry_type: str = "network_flow"
    feature_schema_hash: Optional[str] = None
    provenance: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime
    updated_at: datetime


class TargetCandidateSuggestion(BaseModel):
    column_name: str
    confidence: float
    reason: str
    cardinality: int
    sample_values: List[str] = Field(default_factory=list)


class SchemaInspectionResponse(BaseModel):
    detected_format: str
    is_binary_packet_capture: bool = False
    encoding: str = "utf-8"
    row_count_estimate: int
    column_count: int
    columns: List[str]
    clean_columns: List[str]
    feature_schema_hash: str
    data_types: Dict[str, str]
    missing_counts: Dict[str, int]
    infinity_counts: Dict[str, int]
    duplicate_count: int
    recommended_adapter_id: str
    recommended_adapter_name: str
    adapter_confidence: float
    target_candidate_suggestions: List[TargetCandidateSuggestion] = Field(default_factory=list)
    suggested_target_column: Optional[str] = None
    telemetry_type: str
    is_supported: bool
    warnings: List[str] = Field(default_factory=list)


class UniversalDatasetImportRequest(BaseModel):
    file_path: Optional[str] = None
    display_name: Optional[str] = None
    adapter_id: Optional[str] = None
    target_column: Optional[str] = None
    stratified_sample_size: Optional[int] = Field(50000, description="Optional stratified sample size for large captures")
    random_state: int = 42
    feature_mapping: Optional[Dict[str, str]] = None
    telemetry_modality: Optional[str] = None  # For multi-modality datasets (e.g. ton_iot network, iot, host)


class DatasetPreviewResponse(BaseModel):
    dataset_id: str
    columns: List[str]
    preview_rows: List[Dict[str, Any]]
    total_rows: int


class DatasetTargetUpdateRequest(BaseModel):
    target_column: str


class SampleDatasetLoadRequest(BaseModel):
    sample_type: str = Field(..., description="'cicids2017', 'cicids2017_research', or 'unsw_nb15'")


class CICIDS2017ImportRequest(BaseModel):
    file_path: Optional[str] = Field(None, description="Local path to genuine CICIDS2017 CSV file")
    display_name: Optional[str] = Field(None, description="Custom dataset display name")
    stratified_sample_size: Optional[int] = Field(
        50000,
        description="Target stratified sample size (e.g. 50,000 to 100,000). Set null/0 for full dataset.",
    )
    random_state: int = Field(42, description="Random seed for reproducible stratified sampling")


class DatasetDeleteResponse(BaseModel):
    dataset_id: str
    message: str
    success: bool
