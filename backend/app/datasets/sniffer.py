"""Universal Schema Sniffer & Multi-Format Inspector for EVIDENCEOS."""

import csv
import io
import json
import os
import re
from typing import Dict, Any, List, Tuple, Optional
import numpy as np
import pandas as pd

from app.datasets.models import (
    TargetCandidate,
    SchemaInspectionResult,
    compute_schema_hash,
)


# Known PCAP magic bytes signatures
PCAP_MAGIC_BYTES = {
    b"\xa1\xb2\xc3\xd4": "pcap (microsecond, big-endian)",
    b"\xd4\xc3\xb2\xa1": "pcap (microsecond, little-endian)",
    b"\xa1\xb2\x3c\x4d": "pcap (nanosecond, big-endian)",
    b"\x4d\x3c\xb2\xa1": "pcap (nanosecond, little-endian)",
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"  # Section Header Block

# Target candidate keywords with base confidence weighting
TARGET_KEYWORDS_CONFIDENCE = {
    "label": 0.95,
    "attack_cat": 0.95,
    "attack_category": 0.95,
    "subcategory": 0.85,
    "sub_category": 0.85,
    "class": 0.80,
    "target": 0.80,
    "attack": 0.75,
    "type": 0.60,
    "category": 0.60,
    "threat": 0.70,
}


class SchemaSniffer:
    """
    Non-destructive universal schema inspector.
    Detects format (PCAP, Zeek, CSV, TSV, JSON, JSONL), profiles features,
    detects NaNs and infinities, and generates target candidate suggestions.
    """

    @staticmethod
    def inspect(file_path: str, max_profile_rows: int = 5000) -> SchemaInspectionResult:
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"File not found on disk: {file_path}")

        file_size = os.path.getsize(file_path)
        if file_size == 0:
            return SchemaInspectionResult(
                detected_format="empty",
                is_binary_packet_capture=False,
                encoding="utf-8",
                row_count_estimate=0,
                column_count=0,
                raw_columns=[],
                clean_columns=[],
                feature_schema_hash="empty",
                data_types={},
                missing_counts={},
                infinity_counts={},
                duplicate_count=0,
                recommended_adapter_id="generic_tabular",
                recommended_adapter_name="Generic Tabular Adapter",
                adapter_confidence=0.0,
                is_supported=False,
                warnings=["File is empty (0 bytes)."],
            )

        # 1. Binary Magic Bytes Check (PCAP / PCAPNG)
        binary_format, is_pcap = SchemaSniffer._check_pcap_magic(file_path)
        if is_pcap:
            return SchemaInspectionResult(
                detected_format=binary_format,
                is_binary_packet_capture=True,
                encoding="binary",
                row_count_estimate=0,
                column_count=0,
                raw_columns=[],
                clean_columns=[],
                feature_schema_hash="binary_packet_capture",
                data_types={},
                missing_counts={},
                infinity_counts={},
                duplicate_count=0,
                recommended_adapter_id="pcap_binary",
                recommended_adapter_name="Binary Packet Capture (PCAP/PCAPNG)",
                adapter_confidence=1.0,
                telemetry_type="pcap",
                is_supported=True,
                warnings=[
                    f"Binary packet capture detected ({binary_format}). Tabular row parsing disabled. "
                    "Packet headers and metadata require streaming PCAP inspection."
                ],
                metadata={"file_size_bytes": file_size, "pcap_format": binary_format},
            )

        # 2. Zeek TSV Log Check
        is_zeek, zeek_fields, zeek_types = SchemaSniffer._check_zeek_headers(file_path)
        if is_zeek:
            return SchemaSniffer._profile_zeek_file(file_path, zeek_fields, zeek_types, file_size)

        # 3. JSON / JSONL Check
        is_json, is_jsonl = SchemaSniffer._check_json_format(file_path)
        if is_json:
            return SchemaSniffer._profile_json_file(file_path, is_jsonl=is_jsonl, max_rows=max_profile_rows)

        # 4. Standard Delimited Text (CSV / TSV)
        return SchemaSniffer._profile_tabular_file(file_path, max_profile_rows=max_profile_rows)

    @staticmethod
    def _check_pcap_magic(file_path: str) -> Tuple[str, bool]:
        """Reads initial 4 bytes to check PCAP / PCAPNG magic numbers."""
        try:
            with open(file_path, "rb") as f:
                head = f.read(4)
                if head in PCAP_MAGIC_BYTES:
                    return PCAP_MAGIC_BYTES[head], True
                if head == PCAPNG_MAGIC:
                    return "pcapng", True
        except Exception:
            pass
        return "", False

    @staticmethod
    def _check_zeek_headers(file_path: str) -> Tuple[bool, List[str], List[str]]:
        """Checks for standard Zeek / Bro log header directives (#separator, #fields, #types)."""
        fields = []
        types = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                lines = [f.readline() for _ in range(12)]
            is_zeek = any(line.startswith("#separator") for line in lines) and any(line.startswith("#fields") for line in lines)
            if is_zeek:
                for line in lines:
                    if line.startswith("#fields"):
                        fields = line.strip().split("\t")[1:]
                    elif line.startswith("#types"):
                        types = line.strip().split("\t")[1:]
                return True, fields, types
        except Exception:
            pass
        return False, [], []

    @staticmethod
    def _check_json_format(file_path: str) -> Tuple[bool, bool]:
        """Detects if file is standard JSON array or JSON Lines (.jsonl)."""
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                first_char = ""
                for _ in range(50):
                    char = f.read(1)
                    if not char:
                        break
                    if not char.isspace():
                        first_char = char
                        break

                if first_char == "[":
                    return True, False  # Standard JSON Array
                if first_char == "{":
                    # Check if second line also starts with { (indicative of JSONL)
                    f.seek(0)
                    line1 = f.readline().strip()
                    line2 = f.readline().strip()
                    try:
                        json.loads(line1)
                        if line2:
                            json.loads(line2)
                        return True, True  # JSON Lines
                    except Exception:
                        try:
                            # Might be single large JSON object
                            f.seek(0)
                            json.load(f)
                            return True, False
                        except Exception:
                            pass
        except Exception:
            pass
        return False, False

    @staticmethod
    def _profile_tabular_file(file_path: str, max_profile_rows: int = 5000) -> SchemaInspectionResult:
        """Profiles CSV or TSV files with robust delimiter and encoding discovery."""
        encodings = ["utf-8", "latin-1", "cp1252"]
        chosen_enc = "utf-8"
        df_sample = None
        delimiter = ","

        # 1. Detect delimiter and encoding
        for enc in encodings:
            try:
                with open(file_path, "r", encoding=enc) as f:
                    sample_text = f.read(8192)
                    if "\t" in sample_text and sample_text.count("\t") > sample_text.count(","):
                        delimiter = "\t"
                    elif ";" in sample_text and sample_text.count(";") > sample_text.count(","):
                        delimiter = ";"
                    else:
                        delimiter = ","

                df_sample = pd.read_csv(
                    file_path,
                    sep=delimiter,
                    nrows=max_profile_rows,
                    encoding=enc,
                    skipinitialspace=True,
                    low_memory=False,
                )
                chosen_enc = enc
                break
            except Exception:
                continue

        if df_sample is None or len(df_sample.columns) == 0:
            return SchemaInspectionResult(
                detected_format="unsupported_text",
                is_binary_packet_capture=False,
                encoding=chosen_enc,
                row_count_estimate=0,
                column_count=0,
                raw_columns=[],
                clean_columns=[],
                feature_schema_hash="",
                data_types={},
                missing_counts={},
                infinity_counts={},
                duplicate_count=0,
                recommended_adapter_id="generic_tabular",
                recommended_adapter_name="Generic Tabular Adapter",
                adapter_confidence=0.0,
                is_supported=False,
                warnings=["Failed to parse file as delimited tabular data."],
            )

        raw_columns = list(df_sample.columns)
        clean_columns = [re.sub(r"\s+", " ", str(c).strip()) for c in raw_columns]

        # Check for headerless UNSW-NB15 files
        base_name = os.path.basename(file_path).lower()
        if len(clean_columns) == 49:
            first_is_ip = bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', clean_columns[0]))
            if (("unsw" in base_name or "nb15" in base_name) or first_is_ip) and clean_columns[0].lower() != "srcip":
                from app.datasets.adapters.unsw_nb15 import UNSW_NB15_CANONICAL_COLUMNS
                try:
                    df_sample = pd.read_csv(
                        file_path,
                        sep=delimiter,
                        names=UNSW_NB15_CANONICAL_COLUMNS,
                        header=None,
                        nrows=max_profile_rows,
                        encoding=chosen_enc,
                        skipinitialspace=True,
                        low_memory=False,
                    )
                    raw_columns = list(df_sample.columns)
                    clean_columns = [c.strip() for c in raw_columns]
                except Exception:
                    pass

        df_sample.columns = clean_columns

        # Estimate row count
        row_count = SchemaSniffer._estimate_line_count(file_path)

        # Detect data types, nulls, infinities
        dtypes_map = {col: str(df_sample[col].dtype) for col in clean_columns}
        missing_counts = df_sample.isna().sum().to_dict()
        infinity_counts = {}
        for col in clean_columns:
            if pd.api.types.is_numeric_dtype(df_sample[col]):
                inf_count = int(np.isinf(df_sample[col]).sum())
                if inf_count > 0:
                    infinity_counts[col] = inf_count

        duplicate_count = int(df_sample.duplicated().sum())
        schema_hash = compute_schema_hash(clean_columns, dtypes_map)

        # Detect target suggestions
        suggestions = SchemaSniffer._detect_target_candidates(df_sample)
        suggested_target = suggestions[0].column_name if suggestions else None

        # Determine recommended adapter via AdapterRegistry
        from app.datasets.adapters.registry import DatasetAdapterRegistry
        rec_id, rec_name, conf, tel_type = DatasetAdapterRegistry.match_adapter(file_path, clean_columns)

        fmt = "tsv" if delimiter == "\t" else "csv"
        return SchemaInspectionResult(
            detected_format=fmt,
            is_binary_packet_capture=False,
            encoding=chosen_enc,
            row_count_estimate=row_count,
            column_count=len(clean_columns),
            raw_columns=raw_columns,
            clean_columns=clean_columns,
            feature_schema_hash=schema_hash,
            data_types=dtypes_map,
            missing_counts=missing_counts,
            infinity_counts=infinity_counts,
            duplicate_count=duplicate_count,
            recommended_adapter_id=rec_id,
            recommended_adapter_name=rec_name,
            adapter_confidence=conf,
            target_candidate_suggestions=suggestions,
            suggested_target_column=suggested_target,
            telemetry_type=tel_type,
            is_supported=True,
            metadata={"delimiter": delimiter, "sample_rows_analyzed": len(df_sample)},
        )

    @staticmethod
    def _profile_zeek_file(file_path: str, fields: List[str], types: List[str], file_size: int) -> SchemaInspectionResult:
        """Profiles a Zeek structured TSV log file."""
        clean_fields = [f.strip() for f in fields]
        dtypes = {clean_fields[i]: types[i] if i < len(types) else "string" for i in range(len(clean_fields))}
        row_count = SchemaSniffer._estimate_line_count(file_path)
        schema_hash = compute_schema_hash(clean_fields, dtypes)

        suggestions = [
            TargetCandidate(
                column_name="conn_state",
                confidence=0.70,
                reason="Zeek connection state indicator (e.g. S0, SF, REJ, RSTO)",
                cardinality=12,
                sample_values=["SF", "S0", "REJ"],
            )
        ] if "conn_state" in clean_fields else []

        return SchemaInspectionResult(
            detected_format="zeek",
            is_binary_packet_capture=False,
            encoding="utf-8",
            row_count_estimate=row_count,
            column_count=len(clean_fields),
            raw_columns=fields,
            clean_columns=clean_fields,
            feature_schema_hash=schema_hash,
            data_types=dtypes,
            missing_counts={col: 0 for col in clean_fields},
            infinity_counts={},
            duplicate_count=0,
            recommended_adapter_id="zeek_log",
            recommended_adapter_name="Zeek Network Event Log Adapter",
            adapter_confidence=0.95,
            target_candidate_suggestions=suggestions,
            suggested_target_column=suggestions[0].column_name if suggestions else None,
            telemetry_type="zeek_log",
            is_supported=True,
            metadata={"zeek_types": types, "file_size_bytes": file_size},
        )

    @staticmethod
    def _profile_json_file(file_path: str, is_jsonl: bool, max_rows: int = 5000) -> SchemaInspectionResult:
        """Profiles JSON array or JSON Lines files."""
        records = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="replace") as f:
                if is_jsonl:
                    for _ in range(max_rows):
                        line = f.readline()
                        if not line:
                            break
                        line_str = line.strip()
                        if line_str:
                            records.append(json.loads(line_str))
                else:
                    data = json.load(f)
                    records = data[:max_rows] if isinstance(data, list) else [data]
        except Exception as e:
            return SchemaInspectionResult(
                detected_format="json" if not is_jsonl else "jsonl",
                is_binary_packet_capture=False,
                encoding="utf-8",
                row_count_estimate=0,
                column_count=0,
                raw_columns=[],
                clean_columns=[],
                feature_schema_hash="",
                data_types={},
                missing_counts={},
                infinity_counts={},
                duplicate_count=0,
                recommended_adapter_id="generic_tabular",
                recommended_adapter_name="Generic Tabular Adapter",
                adapter_confidence=0.0,
                is_supported=False,
                warnings=[f"Failed to parse JSON file: {str(e)}"],
            )

        if not records:
            return SchemaInspectionResult(
                detected_format="json" if not is_jsonl else "jsonl",
                is_binary_packet_capture=False,
                encoding="utf-8",
                row_count_estimate=0,
                column_count=0,
                raw_columns=[],
                clean_columns=[],
                feature_schema_hash="",
                data_types={},
                missing_counts={},
                infinity_counts={},
                duplicate_count=0,
                recommended_adapter_id="generic_tabular",
                recommended_adapter_name="Generic Tabular Adapter",
                adapter_confidence=0.0,
                is_supported=False,
                warnings=["JSON file contains no record objects."],
            )

        df = pd.DataFrame(records)
        raw_columns = list(df.columns)
        clean_columns = [c.strip() for c in raw_columns]
        df.columns = clean_columns

        dtypes_map = {c: str(df[c].dtype) for c in clean_columns}
        missing_counts = df.isna().sum().to_dict()
        suggestions = SchemaSniffer._detect_target_candidates(df)

        from app.datasets.adapters.registry import DatasetAdapterRegistry
        rec_id, rec_name, conf, tel_type = DatasetAdapterRegistry.match_adapter(file_path, clean_columns)

        return SchemaInspectionResult(
            detected_format="jsonl" if is_jsonl else "json",
            is_binary_packet_capture=False,
            encoding="utf-8",
            row_count_estimate=len(records) if not is_jsonl else SchemaSniffer._estimate_line_count(file_path),
            column_count=len(clean_columns),
            raw_columns=raw_columns,
            clean_columns=clean_columns,
            feature_schema_hash=compute_schema_hash(clean_columns, dtypes_map),
            data_types=dtypes_map,
            missing_counts=missing_counts,
            infinity_counts={},
            duplicate_count=int(df.duplicated().sum()),
            recommended_adapter_id=rec_id,
            recommended_adapter_name=rec_name,
            adapter_confidence=conf,
            target_candidate_suggestions=suggestions,
            suggested_target_column=suggestions[0].column_name if suggestions else None,
            telemetry_type=tel_type,
            is_supported=True,
        )

    @staticmethod
    def _detect_target_candidates(df: pd.DataFrame) -> List[TargetCandidate]:
        """
        Discovers target column candidates using name heuristics and cardinality analysis.
        Returns a sorted list of candidate suggestions with confidence ratings.
        """
        candidates: List[TargetCandidate] = []
        num_rows = len(df)

        for col in df.columns:
            col_lower = col.lower().strip()
            series = df[col]
            num_unique = series.nunique()

            # Rule 1: High cardinality (>80% of rows or >500 unique) is almost never a target label
            if num_unique > 500 or (num_rows > 10 and (num_unique / num_rows) > 0.80):
                continue

            # Rule 2: Float columns with continuous distributions are rarely target classes
            if pd.api.types.is_float_dtype(series) and num_unique > 10:
                continue

            confidence = 0.0
            reasons = []

            # Check keyword matches
            for kw, weight in TARGET_KEYWORDS_CONFIDENCE.items():
                if col_lower == kw:
                    confidence = max(confidence, weight)
                    reasons.append(f"Exact match on target keyword '{kw}'")
                elif kw in col_lower:
                    confidence = max(confidence, weight * 0.75)
                    reasons.append(f"Contains keyword '{kw}'")

            # Check categorical cardinality traits
            if 2 <= num_unique <= 30:
                if confidence > 0:
                    confidence = min(0.99, confidence + 0.10)
                elif series.dtype == object or str(series.dtype) == "string":
                    confidence = 0.50
                    reasons.append("Discrete categorical feature with 2-30 distinct classes")

            if confidence >= 0.40:
                sample_vals = [str(x) for x in series.dropna().unique()[:5]]
                candidates.append(
                    TargetCandidate(
                        column_name=col,
                        confidence=round(confidence, 2),
                        reason="; ".join(reasons) or "Discrete categorical distribution",
                        cardinality=num_unique,
                        sample_values=sample_vals,
                    )
                )

        # Sort candidates descending by confidence
        candidates.sort(key=lambda c: c.confidence, reverse=True)
        return candidates

    @staticmethod
    def _estimate_line_count(file_path: str) -> int:
        """Estimates total line count using 1MB chunk reading."""
        count = 0
        try:
            with open(file_path, "rb") as f:
                while chunk := f.read(1024 * 1024):
                    count += chunk.count(b"\n")
        except Exception:
            count = 0
        return max(1, count)
