import os
import shutil
import json
from typing import List, Optional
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
)
from app.datasets.processor import (
    sanitize_filename,
    validate_csv_file,
    analyze_csv_dataset,
    compute_label_distribution,
    get_preview_rows,
)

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
    )
    db.add(dataset)
    db.commit()
    db.refresh(dataset)

    return _format_dataset_response(dataset)


@router.post("/load-sample", response_model=DatasetResponse, status_code=status.HTTP_201_CREATED)
def load_sample_dataset(
    req: SampleDatasetLoadRequest,
    db: Session = Depends(get_db),
):
    sample_key = req.sample_type.strip().lower()
    sample_map = {
        "cicids2017": ("sample_cicids2017.csv", "CICIDS2017 Synthetic Benchmark (Flows)"),
        "unsw_nb15": ("sample_unsw_nb15.csv", "UNSW-NB15 Synthetic Benchmark (Features)"),
    }

    if sample_key not in sample_map:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown sample type '{req.sample_type}'. Supported: 'cicids2017', 'unsw_nb15'.",
        )

    filename, default_name = sample_map[sample_key]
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
