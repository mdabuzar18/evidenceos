import os
import shutil
import json
from datetime import datetime, timezone
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, status
from sqlalchemy.orm import Session
from app.core.config import settings
from app.database.session import get_db
from app.models.entities import Dataset, DatasetJob
from app.schemas.dataset import (
    DatasetResponse,
    DatasetPreviewResponse,
    DatasetTargetUpdateRequest,
    SampleDatasetLoadRequest,
    DatasetDeleteResponse,
    CICIDS2017ImportRequest,
    TargetCandidateSuggestion,
    SchemaInspectionResponse,
    UniversalDatasetImportRequest,
)
from app.datasets.processor import (
    sanitize_filename,
    validate_csv_file,
    analyze_csv_dataset,
    compute_label_distribution,
    get_preview_rows,
)
from app.datasets.cicids2017 import (
    import_cicids2017_csv,
    compute_file_sha256,
    validate_cicids2017_schema,
)
from app.datasets.sniffer import SchemaSniffer
from app.datasets.adapters.registry import DatasetAdapterRegistry
from app.datasets.models import compute_schema_hash
import app.datasets.adapters  # Registers all adapters

router = APIRouter()


def _format_dataset_response(ds: Dataset) -> DatasetResponse:
    return DatasetResponse(
        id=ds.id,
        name=ds.name,
        filename=ds.filename,
        file_size_bytes=ds.file_size_bytes or 0,
        row_count=ds.row_count or 0,
        column_count=ds.column_count or 0,
        columns=json.loads(ds.columns_json or "[]"),
        data_types=json.loads(ds.data_types_json or "{}"),
        missing_values=json.loads(ds.missing_values_json or "{}"),
        duplicate_count=ds.duplicate_count or 0,
        target_column=ds.target_column,
        label_distribution=json.loads(ds.label_distribution_json or "{}"),
        status=ds.status,
        error_message=ds.error_message,
        is_synthetic=bool(ds.is_synthetic),
        sha256_hash=ds.sha256_hash,
        dataset_type=ds.dataset_type or "unknown",
        adapter_id=ds.adapter_id or "generic_tabular",
        adapter_version=ds.adapter_version or "1.0.0",
        telemetry_type=ds.telemetry_type or "network_flow",
        feature_schema_hash=ds.feature_schema_hash,
        provenance=json.loads(ds.provenance_json or "{}"),
        created_at=ds.created_at,
        updated_at=ds.updated_at,
    )


@router.post("/upload", response_model=DatasetResponse, status_code=status.HTTP_201_CREATED)
async def upload_dataset(
    file: UploadFile = File(...),
    dataset_name: Optional[str] = Form(None),
    db: Session = Depends(get_db),
):
    if not file.filename or not file.filename.lower().endswith(".csv"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file format. Only CSV (.csv) files are supported.",
        )

    clean_filename = sanitize_filename(file.filename)
    target_path = os.path.join(settings.UPLOAD_DIR, clean_filename)

    # Prevent overwriting by appending counter if needed
    base_name, ext = os.path.splitext(clean_filename)
    counter = 1
    while os.path.exists(target_path):
        clean_filename = f"{base_name}_{counter}{ext}"
        target_path = os.path.join(settings.UPLOAD_DIR, clean_filename)
        counter += 1

    # Stream write in chunks (max 100MB check)
    max_bytes = 100 * 1024 * 1024  # 100MB limit for M2 8GB safety
    total_written = 0

    try:
        with open(target_path, "wb") as buffer:
            while chunk := await file.read(1024 * 1024):  # 1MB chunks
                total_written += len(chunk)
                if total_written > max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail="File exceeds maximum allowed size limit of 100 MB.",
                    )
                buffer.write(chunk)
    except HTTPException:
        if os.path.exists(target_path):
            os.remove(target_path)
        raise
    except Exception as e:
        if os.path.exists(target_path):
            os.remove(target_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to save uploaded file: {str(e)}",
        )

    # Validate file readability
    valid, err_msg = validate_csv_file(target_path)
    if not valid:
        if os.path.exists(target_path):
            os.remove(target_path)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Uploaded CSV validation failed: {err_msg}",
        )

    # Analyze CSV metadata and statistics
    try:
        stats = analyze_csv_dataset(target_path)
    except Exception as e:
        if os.path.exists(target_path):
            os.remove(target_path)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Failed to analyze CSV schema: {str(e)}",
        )

    display_name = dataset_name.strip() if dataset_name and dataset_name.strip() else clean_filename

    # Calculate SHA-256 hash of uploaded file
    sha256_val = compute_file_sha256(target_path)

    # Check whether uploaded file is CICIDS2017 schema
    is_cicids, _, cic_meta = validate_cicids2017_schema(target_path)
    dataset_type = "cicids2017" if is_cicids else "custom"

    provenance = {
        "source": "Analyst Upload",
        "original_filename": file.filename,
        "is_synthetic": False,
        "sha256": sha256_val,
        "ingestion_timestamp": datetime.now(timezone.utc).isoformat(),
        "matched_cicids2017_features": cic_meta.get("matched_column_count", 0) if is_cicids else 0,
    }

    # Match universal adapter & schema hash
    rec_adapter_id, _, _, telemetry_type = DatasetAdapterRegistry.match_adapter(target_path, stats["columns"])
    schema_hash = compute_schema_hash(stats["columns"], stats["data_types"])

    # Create dataset record
    dataset = Dataset(
        name=display_name,
        filename=clean_filename,
        file_path=target_path,
        file_size_bytes=total_written,
        row_count=stats["row_count"],
        column_count=stats["column_count"],
        columns_json=json.dumps(stats["columns"]),
        data_types_json=json.dumps(stats["data_types"]),
        missing_values_json=json.dumps(stats["missing_values"]),
        duplicate_count=stats["duplicate_count"],
        target_column=stats["target_column"],
        label_distribution_json=json.dumps(stats["label_distribution"]),
        status="ready",
        is_synthetic=False,
        sha256_hash=sha256_val,
        dataset_type=dataset_type,
        adapter_id=rec_adapter_id,
        adapter_version="1.0.0",
        telemetry_type=telemetry_type,
        feature_schema_hash=schema_hash,
        provenance_json=json.dumps(provenance),
    )
    db.add(dataset)
    db.commit()
    db.refresh(dataset)

    return _format_dataset_response(dataset)


@router.post("/import-cicids2017", response_model=DatasetResponse, status_code=status.HTTP_201_CREATED)
def import_cicids2017_dataset_endpoint(
    req: CICIDS2017ImportRequest,
    db: Session = Depends(get_db),
):
    """
    Imports a genuine CICIDS2017 network flow CSV file with schema validation,
    SHA-256 provenance calculation, and optional reproducible stratified sampling.
    """
    target_path = req.file_path
    if not target_path or not os.path.exists(target_path):
        # Default to bundled authentic research sample if no file_path provided
        default_research_path = os.path.join(settings.SAMPLES_DIR, "cicids2017_research_sample.csv")
        if os.path.exists(default_research_path):
            target_path = default_research_path
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Specified file_path '{req.file_path}' does not exist on disk.",
            )

    try:
        dataset = import_cicids2017_csv(
            file_path=target_path,
            display_name=req.display_name,
            stratified_sample_size=req.stratified_sample_size,
            random_state=req.random_state,
            db=db,
        )
        return _format_dataset_response(dataset)
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(ve),
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest CICIDS2017 dataset: {str(e)}",
        )


@router.post("/load-sample", response_model=DatasetResponse, status_code=status.HTTP_201_CREATED)
def load_sample_dataset(
    req: SampleDatasetLoadRequest,
    db: Session = Depends(get_db),
):
    sample_key = req.sample_type.strip().lower()
    sample_map = {
        "cicids2017": ("sample_cicids2017.csv", "CICIDS2017 Synthetic Benchmark (Flows)", True, "cicids2017"),
        "cicids2017_research": ("cicids2017_research_sample.csv", "CICIDS2017 Research Capture (UNB Benchmark)", False, "cicids2017"),
        "unsw_nb15": ("sample_unsw_nb15.csv", "UNSW-NB15 Synthetic Benchmark (Features)", True, "unsw_nb15"),
    }

    if sample_key not in sample_map:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown sample type '{req.sample_type}'. Supported: 'cicids2017', 'cicids2017_research', 'unsw_nb15'.",
        )

    filename, default_name, is_synth, ds_type = sample_map[sample_key]
    source_path = os.path.join(settings.SAMPLES_DIR, filename)

    if not os.path.exists(source_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Sample file '{filename}' was not found in {settings.SAMPLES_DIR}.",
        )

    existing = db.query(Dataset).filter(Dataset.name == default_name).first()
    if existing:
        return _format_dataset_response(existing)

    # Copy sample to uploads directory so it can be managed independently
    dest_filename = f"loaded_{filename}"
    dest_path = os.path.join(settings.UPLOAD_DIR, dest_filename)
    shutil.copyfile(source_path, dest_path)

    stats = analyze_csv_dataset(dest_path)
    file_size = os.path.getsize(dest_path)
    sha256_val = compute_file_sha256(dest_path)

    if is_synth:
        provenance = {
            "source": "Synthetic Demonstration Benchmark",
            "is_synthetic": True,
            "description": "Synthetic flow sample for testing and offline development.",
            "sha256": sha256_val,
            "ingestion_timestamp": datetime.now(timezone.utc).isoformat(),
        }
    else:
        provenance = {
            "dataset_name": "CICIDS2017 (Canadian Institute for Cybersecurity)",
            "source": "Canadian Institute for Cybersecurity (CIC) / University of New Brunswick (UNB)",
            "source_url": "https://www.unb.ca/cic/datasets/ids-2017.html",
            "version": "CICIDS2017 v1.0",
            "is_synthetic": False,
            "sha256": sha256_val,
            "ingestion_timestamp": datetime.now(timezone.utc).isoformat(),
            "target_column": "Label",
        }

    schema_hash = compute_schema_hash(stats["columns"], stats["data_types"])

    dataset = Dataset(
        name=default_name,
        filename=dest_filename,
        file_path=dest_path,
        file_size_bytes=file_size,
        row_count=stats["row_count"],
        column_count=stats["column_count"],
        columns_json=json.dumps(stats["columns"]),
        data_types_json=json.dumps(stats["data_types"]),
        missing_values_json=json.dumps(stats["missing_values"]),
        duplicate_count=stats["duplicate_count"],
        target_column=stats["target_column"],
        label_distribution_json=json.dumps(stats["label_distribution"]),
        status="ready",
        is_synthetic=is_synth,
        sha256_hash=sha256_val,
        dataset_type=ds_type,
        adapter_id=ds_type,
        adapter_version="1.0.0",
        telemetry_type="network_flow",
        feature_schema_hash=schema_hash,
        provenance_json=json.dumps(provenance),
    )
    db.add(dataset)
    db.commit()
    db.refresh(dataset)

    return _format_dataset_response(dataset)


@router.get("", response_model=List[DatasetResponse])
def list_datasets(db: Session = Depends(get_db)):
    datasets = db.query(Dataset).order_by(Dataset.created_at.desc()).all()
    return [_format_dataset_response(ds) for ds in datasets]


@router.get("/{dataset_id}", response_model=DatasetResponse)
def get_dataset(dataset_id: str, db: Session = Depends(get_db)):
    dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not dataset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dataset with ID '{dataset_id}' not found.",
        )
    return _format_dataset_response(dataset)


@router.get("/{dataset_id}/preview", response_model=DatasetPreviewResponse)
def preview_dataset(dataset_id: str, limit: int = 20, db: Session = Depends(get_db)):
    dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not dataset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dataset with ID '{dataset_id}' not found.",
        )

    if not os.path.exists(dataset.file_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Dataset physical file is missing from disk.",
        )

    rows = get_preview_rows(dataset.file_path, limit=limit)
    cols = json.loads(dataset.columns_json or "[]")

    return DatasetPreviewResponse(
        dataset_id=dataset.id,
        columns=cols,
        preview_rows=rows,
        total_rows=dataset.row_count or len(rows),
    )


@router.put("/{dataset_id}/target", response_model=DatasetResponse)
def set_target_column(
    dataset_id: str,
    req: DatasetTargetUpdateRequest,
    db: Session = Depends(get_db),
):
    dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not dataset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dataset with ID '{dataset_id}' not found.",
        )

    columns = json.loads(dataset.columns_json or "[]")
    if req.target_column not in columns:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Column '{req.target_column}' does not exist in dataset columns.",
        )

    dataset.target_column = req.target_column
    if os.path.exists(dataset.file_path):
        new_dist = compute_label_distribution(dataset.file_path, req.target_column)
        dataset.label_distribution_json = json.dumps(new_dist)

    db.commit()
    db.refresh(dataset)

    return _format_dataset_response(dataset)


@router.delete("/{dataset_id}", response_model=DatasetDeleteResponse)
def delete_dataset(dataset_id: str, db: Session = Depends(get_db)):
    dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
    if not dataset:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Dataset with ID '{dataset_id}' not found.",
        )

    # Safely remove file if it exists and is inside data/uploads
    file_path = dataset.file_path
    if file_path and os.path.exists(file_path):
        try:
            # Prevent deleting outside data/uploads or samples
            normalized = os.path.abspath(file_path)
            uploads_dir = os.path.abspath(settings.UPLOAD_DIR)
            if normalized.startswith(uploads_dir):
                os.remove(normalized)
        except Exception:
            pass

    db.delete(dataset)
    db.commit()

    return DatasetDeleteResponse(
        dataset_id=dataset_id,
        message=f"Dataset '{dataset.name}' and associated files successfully deleted.",
        success=True,
    )


@router.get("/adapters/registry", response_model=List[Dict[str, Any]])
def list_dataset_adapters():
    """Returns all registered dataset adapters and their schema specifications."""
    return DatasetAdapterRegistry.list_adapters()


@router.post("/inspect-file", response_model=SchemaInspectionResponse)
async def inspect_file_schema(
    file_path: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
):
    """
    Non-destructive universal schema inspector.
    Detects formats (PCAP, Zeek, CSV, TSV, JSON, JSONL), profiles features,
    discovers candidate target columns, and recommends an ingestion adapter.
    """
    target_path = None
    temp_created = False
    try:
        if file and file.filename:
            clean_filename = sanitize_filename(file.filename)
            target_path = os.path.join(settings.UPLOAD_DIR, f"inspect_{clean_filename}")
            temp_created = True
            with open(target_path, "wb") as buffer:
                while chunk := await file.read(1024 * 1024):
                    buffer.write(chunk)
        elif file_path:
            if not os.path.exists(file_path):
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Specified file path does not exist: {file_path}",
                )
            target_path = file_path
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Either 'file_path' or an uploaded 'file' must be provided for inspection.",
            )

        res = SchemaSniffer.inspect(target_path)
        return SchemaInspectionResponse(
            detected_format=res.detected_format,
            is_binary_packet_capture=res.is_binary_packet_capture,
            encoding=res.encoding,
            row_count_estimate=res.row_count_estimate,
            column_count=res.column_count,
            columns=res.raw_columns,
            clean_columns=res.clean_columns,
            feature_schema_hash=res.feature_schema_hash,
            data_types=res.data_types,
            missing_counts=res.missing_counts,
            infinity_counts=res.infinity_counts,
            duplicate_count=res.duplicate_count,
            recommended_adapter_id=res.recommended_adapter_id,
            recommended_adapter_name=res.recommended_adapter_name,
            adapter_confidence=res.adapter_confidence,
            target_candidate_suggestions=[
                TargetCandidateSuggestion(
                    column_name=c.column_name,
                    confidence=c.confidence,
                    reason=c.reason,
                    cardinality=c.cardinality,
                    sample_values=c.sample_values,
                )
                for c in res.target_candidate_suggestions
            ],
            suggested_target_column=res.suggested_target_column,
            telemetry_type=res.telemetry_type,
            is_supported=res.is_supported,
            warnings=res.warnings,
        )
    finally:
        if temp_created and target_path and os.path.exists(target_path):
            try:
                os.remove(target_path)
            except Exception:
                pass


@router.post("/import-universal", response_model=DatasetResponse, status_code=status.HTTP_201_CREATED)
def import_universal_dataset(
    req: UniversalDatasetImportRequest,
    db: Session = Depends(get_db),
):
    """
    Imports heterogeneous cybersecurity telemetry via domain-agnostic adapters.
    Supports CICIDS2017, CSE-CIC-IDS2018, UNSW-NB15, ToN_IoT, Bot-IoT, Zeek, PCAP, and custom schemas.
    """
    if not req.file_path or not os.path.exists(req.file_path):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Specified dataset file does not exist: {req.file_path}",
        )

    # 1. Resolve adapter
    adapter_cls = None
    if req.adapter_id:
        adapter_cls = DatasetAdapterRegistry.get(req.adapter_id)
        if not adapter_cls:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unknown adapter_id '{req.adapter_id}'. Registered: {[a['adapter_id'] for a in DatasetAdapterRegistry.list_adapters()]}",
            )
    else:
        # Match using SchemaSniffer
        sniff_res = SchemaSniffer.inspect(req.file_path, max_profile_rows=20)
        adapter_cls = DatasetAdapterRegistry.get(sniff_res.recommended_adapter_id) or DatasetAdapterRegistry.get("generic_tabular")

    try:
        custom_meta: Dict[str, Any] = {}
        if req.telemetry_modality:
            custom_meta["telemetry_modality"] = req.telemetry_modality
        if req.feature_mapping:
            custom_meta["analyst_feature_mapping"] = req.feature_mapping

        dataset = adapter_cls.import_dataset(
            file_path=req.file_path,
            display_name=req.display_name,
            target_column=req.target_column,
            stratified_sample_size=req.stratified_sample_size,
            random_state=req.random_state,
            db=db,
            custom_metadata=custom_meta,
        )
        return _format_dataset_response(dataset)
    except ValueError as ve:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(ve),
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to ingest dataset: {str(e)}",
        )
