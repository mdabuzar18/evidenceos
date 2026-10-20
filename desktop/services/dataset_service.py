import os
import shutil
import json
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.session import SessionLocal
from app.models.entities import Dataset
from app.datasets.processor import (
    sanitize_filename,
    validate_csv_file,
    analyze_csv_dataset,
    compute_label_distribution,
    get_preview_rows,
)


class DatasetService:
    @staticmethod
    def list_datasets(db: Optional[Session] = None) -> List[Dataset]:
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True
        try:
            return db.query(Dataset).order_by(Dataset.created_at.desc()).all()
        finally:
            if close_session:
                db.close()

    @staticmethod
    def get_dataset(dataset_id: str, db: Optional[Session] = None) -> Optional[Dataset]:
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True
        try:
            return db.query(Dataset).filter(Dataset.id == dataset_id).first()
        finally:
            if close_session:
                db.close()

    @staticmethod
    def import_csv_file(file_path: str, display_name: Optional[str] = None, db: Optional[Session] = None) -> Dataset:
        """
        Imports a CSV file via native file dialog.
        Validates the CSV, copies to data/uploads/, profiles schema, and records in SQLite.
        """
        valid, err_msg = validate_csv_file(file_path)
        if not valid:
            raise ValueError(f"CSV Validation Error: {err_msg}")

        original_filename = os.path.basename(file_path)
        clean_filename = sanitize_filename(original_filename)
        dest_path = os.path.join(settings.UPLOAD_DIR, clean_filename)

        # Prevent collision
        base_name, ext = os.path.splitext(clean_filename)
        counter = 1
        while os.path.exists(dest_path):
            clean_filename = f"{base_name}_{counter}{ext}"
            dest_path = os.path.join(settings.UPLOAD_DIR, clean_filename)
            counter += 1

        # Copy to uploads storage
        shutil.copyfile(file_path, dest_path)
        file_size = os.path.getsize(dest_path)

        # Perform chunked profiling
        stats = analyze_csv_dataset(dest_path)

        name = display_name.strip() if display_name and display_name.strip() else original_filename

        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            dataset = Dataset(
                name=name,
                filename=clean_filename,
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
            return dataset
        finally:
            if close_session:
                db.close()

    @staticmethod
    def load_sample_dataset(sample_key: str = "cicids2017", db: Optional[Session] = None) -> Dataset:
        """
        Loads one of the packaged IDS benchmark sample datasets.
        """
        sample_map = {
            "cicids2017": ("sample_cicids2017.csv", "CICIDS2017 Synthetic Benchmark (Flows)"),
            "unsw_nb15": ("sample_unsw_nb15.csv", "UNSW-NB15 Synthetic Benchmark (Features)"),
        }

        key = sample_key.strip().lower()
        if key not in sample_map:
            raise ValueError(f"Unknown sample key '{sample_key}'. Choose from: {list(sample_map.keys())}")

        filename, default_name = sample_map[key]
        source_path = os.path.join(settings.SAMPLES_DIR, filename)

        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True
        try:
            existing = db.query(Dataset).filter(Dataset.name == default_name).first()
            if existing:
                return existing
            return DatasetService.import_csv_file(source_path, display_name=default_name, db=db)
        finally:
            if close_session:
                db.close()

    @staticmethod
    def get_preview_data(dataset_id: str, limit: int = 50, db: Optional[Session] = None) -> Dict[str, Any]:
        """
        Retrieves column headers and row dictionaries for tabular display.
        """
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
            if not dataset:
                raise ValueError(f"Dataset {dataset_id} not found.")

            if not os.path.exists(dataset.file_path):
                raise FileNotFoundError(f"Physical file missing for dataset {dataset_id}.")

            rows = get_preview_rows(dataset.file_path, limit=limit)
            cols = json.loads(dataset.columns_json or "[]")
            return {
                "columns": cols,
                "rows": rows,
                "total_rows": dataset.row_count,
                "target_column": dataset.target_column,
                "label_distribution": json.loads(dataset.label_distribution_json or "{}"),
            }
        finally:
            if close_session:
                db.close()

    @staticmethod
    def set_target_column(dataset_id: str, target_column: str, db: Optional[Session] = None) -> Dataset:
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
            if not dataset:
                raise ValueError(f"Dataset {dataset_id} not found.")

            cols = json.loads(dataset.columns_json or "[]")
            if target_column not in cols:
                raise ValueError(f"Column '{target_column}' is not in dataset columns.")

            dataset.target_column = target_column
            if os.path.exists(dataset.file_path):
                dist = compute_label_distribution(dataset.file_path, target_column)
                dataset.label_distribution_json = json.dumps(dist)

            db.commit()
            db.refresh(dataset)
            return dataset
        finally:
            if close_session:
                db.close()

    @staticmethod
    def delete_dataset(dataset_id: str, db: Optional[Session] = None) -> bool:
        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            dataset = db.query(Dataset).filter(Dataset.id == dataset_id).first()
            if not dataset:
                return False

            if dataset.file_path and os.path.exists(dataset.file_path):
                try:
                    norm = os.path.abspath(dataset.file_path)
                    uploads_dir = os.path.abspath(settings.UPLOAD_DIR)
                    if norm.startswith(uploads_dir):
                        os.remove(norm)
                except Exception:
                    pass

            db.delete(dataset)
            db.commit()
            return True
        finally:
            if close_session:
                db.close()
