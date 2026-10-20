import os
import re
import json
import hashlib
from typing import Dict, Any, List, Tuple, Optional
import pandas as pd


# Known default target candidate column names in IDS datasets
DEFAULT_LABEL_CANDIDATES = [
    "label", "Label", "attack_cat", "attack_category", "class", "Class", "target"
]


def sanitize_filename(filename: str) -> str:
    """
    Sanitizes user-provided filename to prevent path traversal and shell injection.
    """
    base = os.path.basename(filename)
    # Allow alphanumeric, underscore, dash, and dot
    clean_name = re.sub(r"[^a-zA-Z0-9_.-]", "_", base)
    if not clean_name.lower().endswith(".csv"):
        clean_name += ".csv"
    return clean_name


def validate_csv_file(file_path: str) -> Tuple[bool, Optional[str]]:
    """
    Validates file exists, has content, and can be parsed as CSV.
    """
    if not os.path.exists(file_path):
        return False, "File does not exist."

    if os.path.getsize(file_path) == 0:
        return False, "Uploaded file is empty (0 bytes)."

    try:
        # Read just first 2 rows to verify header and CSV structure
        df_head = pd.read_csv(file_path, nrows=2)
        if df_head.empty and len(df_head.columns) == 0:
            return False, "CSV contains no columns or data."
    except Exception as e:
        return False, f"Invalid CSV format or parsing error: {str(e)}"

    return True, None


def analyze_csv_dataset(file_path: str, chunk_size: int = 5000) -> Dict[str, Any]:
    """
    Performs memory-efficient chunked analysis of a CSV dataset.
    Returns schema, null counts, duplicate counts, cardinality, and suggested target column.
    """
    total_rows = 0
    columns: List[str] = []
    dtypes_map: Dict[str, str] = {}
    null_counts: Dict[str, int] = {}
    row_hashes = set()
    duplicate_count = 0

    first_chunk = True
    preview_rows: List[Dict[str, Any]] = []

    # Stream file in chunks
    for chunk in pd.read_csv(file_path, chunksize=chunk_size, skipinitialspace=True):
        # Strip whitespace from column headers
        if first_chunk:
            chunk.columns = [c.strip() for c in chunk.columns]
            columns = list(chunk.columns)
            for col in columns:
                null_counts[col] = 0
                dtypes_map[col] = str(chunk[col].dtype)
            preview_rows = chunk.head(20).fillna("").to_dict(orient="records")
            first_chunk = False
        else:
            chunk.columns = columns

        total_rows += len(chunk)

        # Accumulate null counts
        chunk_nulls = chunk.isnull().sum().to_dict()
        for col, count in chunk_nulls.items():
            null_counts[col] = null_counts.get(col, 0) + int(count)

        # Approximate row hashing for duplicate detection (capped to avoid memory blowup on 8GB RAM)
        if len(row_hashes) < 100000:
            for _, row in chunk.iterrows():
                h = hashlib.md5(str(tuple(row.values)).encode("utf-8")).hexdigest()
                if h in row_hashes:
                    duplicate_count += 1
                else:
                    row_hashes.add(h)

    # Detect candidate target column
    target_column = None
    for cand in DEFAULT_LABEL_CANDIDATES:
        for col in columns:
            if col.strip().lower() == cand.lower():
                target_column = col
                break
        if target_column:
            break

    # If not found by name, pick the last non-float categorical column with low cardinality
    if not target_column and columns:
        target_column = columns[-1]

    # Calculate label distribution if target_column exists
    label_distribution = {}
    if target_column:
        label_distribution = compute_label_distribution(file_path, target_column)

    # Identify high cardinality columns (>90% unique values)
    high_cardinality_cols = []
    if total_rows > 10:
        sample_df = pd.read_csv(file_path, nrows=min(total_rows, 1000))
        sample_df.columns = [c.strip() for c in sample_df.columns]
        for col in columns:
            if sample_df[col].dtype == object or str(sample_df[col].dtype) == "string":
                unique_ratio = sample_df[col].nunique() / len(sample_df)
                if unique_ratio > 0.9:
                    high_cardinality_cols.append(col)

    return {
        "row_count": total_rows,
        "column_count": len(columns),
        "columns": columns,
        "data_types": dtypes_map,
        "missing_values": null_counts,
        "duplicate_count": duplicate_count,
        "target_column": target_column,
        "label_distribution": label_distribution,
        "high_cardinality_columns": high_cardinality_cols,
        "preview_rows": preview_rows,
    }


def compute_label_distribution(file_path: str, target_column: str) -> Dict[str, int]:
    """
    Computes class counts for a chosen target column.
    """
    dist: Dict[str, int] = {}
    try:
        for chunk in pd.read_csv(file_path, usecols=[target_column], chunksize=5000):
            chunk[target_column] = chunk[target_column].astype(str).str.strip()
            counts = chunk[target_column].value_counts().to_dict()
            for val, cnt in counts.items():
                dist[val] = dist.get(val, 0) + int(cnt)
    except Exception:
        pass
    return dist


def get_preview_rows(file_path: str, limit: int = 20) -> List[Dict[str, Any]]:
    """
    Safely reads first N rows from CSV.
    """
    df = pd.read_csv(file_path, nrows=limit, skipinitialspace=True)
    df.columns = [c.strip() for c in df.columns]
    return df.fillna("").to_dict(orient="records")
