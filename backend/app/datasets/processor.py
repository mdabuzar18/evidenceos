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

UNSW_NB15_CANONICAL_COLUMNS = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes",
    "dbytes", "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload",
    "Spkts", "Dpkts", "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz",
    "trans_depth", "res_bdy_len", "Sjit", "Djit", "Stime", "Ltime", "Sintpkt",
    "Dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
    "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src", "ct_srv_dst",
    "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm",
    "ct_dst_src_ltm", "attack_cat", "label"
]


def is_headerless_unsw_file(file_path: str) -> bool:
    """Checks if first row of CSV contains UNSW-NB15 data rather than column headers."""
    try:
        base_name = os.path.basename(file_path).lower()
        with open(file_path, "r", encoding="latin-1", errors="ignore") as f:
            first_line = f.readline().strip()
            first_tokens = [t.strip() for t in first_line.split(",")]
            if len(first_tokens) == 49:
                first_is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', first_tokens[0]))
                if ("unsw" in base_name or "nb15" in base_name) or first_is_ip:
                    if first_tokens[0].lower() != "srcip":
                        return True
    except Exception:
        pass
    return False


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

    headerless_unsw = is_headerless_unsw_file(file_path)
    csv_kwargs: Dict[str, Any] = {"chunksize": chunk_size, "skipinitialspace": True, "low_memory": False}
    if headerless_unsw:
        csv_kwargs["names"] = UNSW_NB15_CANONICAL_COLUMNS
        csv_kwargs["header"] = None

    # Stream file in chunks
    for chunk in pd.read_csv(file_path, **csv_kwargs):
        # Strip whitespace from column headers
        if first_chunk:
            chunk.columns = [str(c).strip() for c in chunk.columns]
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
        headerless_unsw = is_headerless_unsw_file(file_path)
        if headerless_unsw:
            for chunk in pd.read_csv(file_path, names=UNSW_NB15_CANONICAL_COLUMNS, header=None, usecols=[target_column], chunksize=5000):
                chunk[target_column] = chunk[target_column].astype(str).str.strip()
                counts = chunk[target_column].value_counts().to_dict()
                for val, cnt in counts.items():
                    dist[val] = dist.get(val, 0) + int(cnt)
        else:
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
    headerless_unsw = is_headerless_unsw_file(file_path)
    if headerless_unsw:
        df = pd.read_csv(file_path, nrows=limit, names=UNSW_NB15_CANONICAL_COLUMNS, header=None, skipinitialspace=True)
    else:
        df = pd.read_csv(file_path, nrows=limit, skipinitialspace=True)
    df.columns = [str(c).strip() for c in df.columns]
    return df.fillna("").to_dict(orient="records")
