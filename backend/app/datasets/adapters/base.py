"""Abstract Base Class for EVIDENCEOS Dataset Adapters."""

import os
import re
import json
import hashlib
from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Dict, Any, List, Tuple, Optional
import numpy as np
import pandas as pd
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.entities import Dataset
from app.datasets.models import (
    UnifiedSecurityEvent,
    NetworkContext,
    HostContext,
    IoTContext,
    compute_record_hash,
    compute_schema_hash,
)
from app.datasets.processor import sanitize_filename


def compute_file_sha256(file_path: str, chunk_size: int = 65536) -> str:
    """Computes streaming cryptographic SHA-256 hash of a file."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while block := f.read(chunk_size):
            h.update(block)
    return h.hexdigest()


class BaseDatasetAdapter(ABC):
    """
    Universal Base Adapter for all cybersecurity dataset formats.
    Provides standard interfaces for schema inspection, ingestion,
    stratified sampling, unified event extraction, and provenance recording.
    """
    adapter_id: str = "generic_tabular"
    adapter_version: str = "1.0.0"
    dataset_name: str = "Generic Tabular Dataset"
    telemetry_type: str = "network_flow"  # network_flow, iot_telemetry, host_log, zeek_log, pcap
    default_target_column: Optional[str] = None
    canonical_columns: List[str] = []

    @classmethod
    @abstractmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        """
        Evaluates whether this adapter handles the target file.
        Returns: (is_supported: bool, confidence_score: float [0.0 - 1.0]).
        """

    @classmethod
    def normalize_headers(cls, raw_headers: List[str]) -> Tuple[List[str], Dict[str, str]]:
        """
        Trims whitespace and standardizes header names without losing original raw names.
        Returns (clean_headers, raw_to_clean_map).
        """
        clean_headers = []
        raw_to_clean = {}
        for h in raw_headers:
            clean = re.sub(r"\s+", " ", str(h).strip())
            clean_headers.append(clean)
            raw_to_clean[h] = clean
        return clean_headers, raw_to_clean

    @classmethod
    @abstractmethod
    def extract_unified_event(
        cls,
        row: Dict[str, Any],
        record_idx: int,
        dataset_id: str,
        target_column: Optional[str] = None,
    ) -> UnifiedSecurityEvent:
        """
        Converts an ingested record into a typed UnifiedSecurityEvent.
        Preserves 100% of raw original features in `raw_features`.
        """

    @classmethod
    @abstractmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        """Returns official academic citations, dataset version, and collection metadata."""

    @classmethod
    def perform_stratified_sample(
        cls,
        df: pd.DataFrame,
        target_column: str,
        target_sample_size: int = 50000,
        random_state: int = 42,
    ) -> pd.DataFrame:
        """
        Performs reproducible stratified sampling with minority class protection.
        Guarantees every class with at least 1 record in the source has representation.
        """
        if len(df) <= target_sample_size or target_column not in df.columns:
            return df.copy()

        y = df[target_column].astype(str).str.strip()
        class_counts = y.value_counts()
        total_records = len(df)
        fraction = min(1.0, target_sample_size / total_records)

        sampled_indices = []
        rng = np.random.RandomState(random_state)

        allocations = {}
        for cls_name, count in class_counts.items():
            n_sample = max(1, int(round(count * fraction)))
            n_sample = min(n_sample, count)
            allocations[cls_name] = n_sample

        total_allocated = sum(allocations.values())
        diff = total_allocated - target_sample_size

        # Balance rounding differences so output matches target_sample_size exactly
        if diff != 0:
            sorted_classes = sorted(class_counts.keys(), key=lambda c: class_counts[c], reverse=True)
            idx = 0
            while diff > 0 and idx < len(sorted_classes) * 5:
                c = sorted_classes[idx % len(sorted_classes)]
                if allocations[c] > 1:
                    allocations[c] -= 1
                    diff -= 1
                idx += 1
            while diff < 0 and idx < len(sorted_classes) * 5:
                c = sorted_classes[idx % len(sorted_classes)]
                if allocations[c] < class_counts[c]:
                    allocations[c] += 1
                    diff += 1
                idx += 1

        for cls_name, n_sample in allocations.items():
            cls_indices = df.index[y == cls_name].to_numpy()
            chosen = rng.choice(cls_indices, size=n_sample, replace=False)
            sampled_indices.extend(chosen)

        sampled_indices = sorted(sampled_indices)
        return df.loc[sampled_indices].copy()

    @classmethod
    def load_dataframe(cls, file_path: str) -> pd.DataFrame:
        """Loads dataset file into a pandas DataFrame based on adapter or detected format."""
        if cls.adapter_id == "pcap_binary":
            from app.datasets.adapters.pcap_zeek import PCAPBinaryAdapter
            packets = PCAPBinaryAdapter.parse_pcap_packets(file_path)
            return pd.DataFrame(packets)

        ext = os.path.splitext(file_path)[1].lower()
        if ext == ".jsonl":
            return pd.read_json(file_path, lines=True)
        if ext == ".json":
            return pd.read_json(file_path)

        # Zeek format check
        if cls.adapter_id == "zeek_log" or ext == ".log":
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = [f.readline() for _ in range(15)]
                if any(l.startswith("#fields") for l in lines):
                    fields_line = next(l for l in lines if l.startswith("#fields"))
                    fields = fields_line.strip().split("\t")[1:]
                    return pd.read_csv(
                        file_path,
                        sep="\t",
                        comment="#",
                        names=fields,
                        header=None,
                        na_values=["-", "(empty)"],
                        low_memory=False,
                    )
            except Exception:
                pass

        # UNSW-NB15 headerless check
        if cls.adapter_id == "unsw_nb15":
            try:
                with open(file_path, "r", encoding="latin-1", errors="ignore") as f:
                    first_line = f.readline().strip()
                    tokens = [t.strip() for t in first_line.split(",")]
                    if len(tokens) == 49 and tokens[0].lower() != "srcip":
                        return pd.read_csv(file_path, names=cls.canonical_columns, header=None, skipinitialspace=True, low_memory=False, encoding="latin-1")
            except Exception:
                pass

        # CSV / TSV with encoding fallback
        sep = "\t" if ext in (".tsv", ".tab") else ","
        for enc in ("utf-8", "latin-1", "cp1252"):
            try:
                return pd.read_csv(file_path, sep=sep, skipinitialspace=True, low_memory=False, encoding=enc)
            except UnicodeDecodeError:
                continue
            except Exception:
                break
        return pd.read_csv(file_path, sep=sep, skipinitialspace=True, low_memory=False, encoding="latin-1")

    @classmethod
    def import_dataset(
        cls,
        file_path: str,
        display_name: Optional[str] = None,
        target_column: Optional[str] = None,
        stratified_sample_size: Optional[int] = 50000,
        random_state: int = 42,
        db: Optional[Session] = None,
        custom_metadata: Optional[Dict[str, Any]] = None,
    ) -> Dataset:
        """
        Universal dataset ingestion orchestrator:
        1. Validates file readability and computes original SHA-256.
        2. Normalizes column headers while storing mapping in provenance.
        3. Scans for infinities and NaNs across numeric columns.
        4. Applies stratified sampling if required.
        5. Persists dataset record into SQLite with stable schema hash.
        """
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found on disk: {file_path}")

        sha256_hash = compute_file_sha256(file_path)
        file_size_bytes = os.path.getsize(file_path)
        original_filename = os.path.basename(file_path)

        # 1. Read dataset into dataframe
        df_full = cls.load_dataframe(file_path)
        raw_headers = list(df_full.columns)
        clean_headers, raw_to_clean = cls.normalize_headers(raw_headers)
        df_full.columns = clean_headers

        total_source_rows = len(df_full)

        # 2. Determine target column
        active_target = target_column
        if not active_target or active_target not in clean_headers:
            if cls.default_target_column and cls.default_target_column in clean_headers:
                active_target = cls.default_target_column
            else:
                for cand in ["Label", "label", "attack_cat", "class", "Class", "target"]:
                    if cand in clean_headers:
                        active_target = cand
                        break

        # 3. Scan nulls, infinities, duplicates
        missing_counts = df_full.isna().sum().to_dict()
        infinity_counts = {}
        for col in clean_headers:
            if pd.api.types.is_numeric_dtype(df_full[col]):
                inf_count = int(np.isinf(df_full[col]).sum())
                if inf_count > 0:
                    infinity_counts[col] = inf_count

        duplicate_count = int(df_full.duplicated().sum())
        dtypes_map = {col: str(df_full[col].dtype) for col in clean_headers}
        schema_hash = compute_schema_hash(clean_headers, dtypes_map)

        # 4. Stratified sampling if requested
        needs_sampling = (
            stratified_sample_size is not None
            and stratified_sample_size > 0
            and total_source_rows > stratified_sample_size
            and active_target is not None
        )

        clean_filename = sanitize_filename(f"{cls.adapter_id}_{original_filename}")
        dest_path = os.path.join(settings.UPLOAD_DIR, clean_filename)
        base_name, ext = os.path.splitext(clean_filename)
        counter = 1
        while os.path.exists(dest_path):
            clean_filename = f"{base_name}_{counter}{ext}"
            dest_path = os.path.join(settings.UPLOAD_DIR, clean_filename)
            counter += 1

        if needs_sampling:
            df_sampled = cls.perform_stratified_sample(
                df_full,
                target_column=active_target,
                target_sample_size=stratified_sample_size,
                random_state=random_state,
            )
            df_sampled.to_csv(dest_path, index=False)
            final_rows = len(df_sampled)
            final_label_dist = df_sampled[active_target].astype(str).str.strip().value_counts().to_dict() if active_target else {}
            sampling_strategy = f"stratified_sample_{final_rows}_from_{total_source_rows}_seed_{random_state}"
        else:
            df_full.to_csv(dest_path, index=False)
            final_rows = len(df_full)
            final_label_dist = df_full[active_target].astype(str).str.strip().value_counts().to_dict() if active_target else {}
            sampling_strategy = "full_uncompressed"

        # 5. Provenance assembling
        provenance = cls.get_provenance_metadata(file_path)
        provenance.update({
            "adapter_id": cls.adapter_id,
            "adapter_version": cls.adapter_version,
            "original_filename": original_filename,
            "original_sha256": sha256_hash,
            "total_source_rows": total_source_rows,
            "imported_rows": final_rows,
            "sampling_strategy": sampling_strategy,
            "random_state": random_state if needs_sampling else None,
            "ingestion_timestamp": datetime.now(timezone.utc).isoformat(),
            "feature_schema_hash": schema_hash,
            "infinity_counts": infinity_counts,
            "raw_to_clean_columns": raw_to_clean,
            **(custom_metadata or {}),
        })

        name = display_name.strip() if display_name and display_name.strip() else f"{cls.dataset_name} ({original_filename})"

        from app.database.session import SessionLocal

        close_session = False
        if db is None:
            db = SessionLocal()
            close_session = True

        try:
            dataset = Dataset(
                name=name,
                filename=clean_filename,
                file_path=dest_path,
                file_size_bytes=os.path.getsize(dest_path),
                row_count=final_rows,
                column_count=len(clean_headers),
                columns_json=json.dumps(clean_headers),
                data_types_json=json.dumps(dtypes_map),
                missing_values_json=json.dumps(missing_counts),
                duplicate_count=duplicate_count,
                target_column=active_target,
                label_distribution_json=json.dumps(final_label_dist),
                status="ready",
                is_synthetic=bool(provenance.get("is_synthetic", False)),
                sha256_hash=sha256_hash,
                dataset_type=cls.adapter_id,
                adapter_id=cls.adapter_id,
                adapter_version=cls.adapter_version,
                telemetry_type=cls.telemetry_type,
                feature_schema_hash=schema_hash,
                provenance_json=json.dumps(provenance),
            )
            db.add(dataset)
            db.commit()
            db.refresh(dataset)
            return dataset
        finally:
            if close_session:
                db.close()
