"""Generic Tabular Dataset Adapter for EVIDENCEOS.

Provides fallback ingestion for analyst-provided custom datasets in CSV, TSV, JSON, or JSONL.
Preserves 100% of features in raw_features with zero feature fabrication.
"""

import os
from typing import Dict, Any, List, Tuple, Optional

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.models import (
    UnifiedSecurityEvent,
    NetworkContext,
    HostContext,
    IoTContext,
    compute_record_hash,
)


class GenericTabularAdapter(BaseDatasetAdapter):
    """
    Universal fallback adapter for custom analyst-supplied datasets.
    Dynamically maps network, host, or IoT features based on column names
    while storing all original fields completely unmutated.
    """
    adapter_id: str = "generic_tabular"
    adapter_version: str = "1.0.0"
    dataset_name: str = "Generic Cybersecurity Telemetry"
    telemetry_type: str = "network_flow"
    default_target_column: Optional[str] = "label"
    canonical_columns: List[str] = []

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        # Always available as a baseline fallback
        return True, 0.20

    @classmethod
    def extract_unified_event(
        cls,
        row: Dict[str, Any],
        record_idx: int,
        dataset_id: str,
        target_column: Optional[str] = None,
    ) -> UnifiedSecurityEvent:
        row_lower = {k.lower(): v for k, v in row.items()}
        target_col = (target_column or cls.default_target_column or "label").lower()

        label_val = str(row_lower.get(target_col, "Unknown")).strip() if target_col in row_lower else None

        # Heuristic network context extraction
        src_ip = None
        dst_ip = None
        for k in ["src_ip", "srcip", "source_ip", "saddr", "src", "client_ip"]:
            if k in row_lower and row_lower[k]:
                src_ip = str(row_lower[k])
                break

        for k in ["dst_ip", "dstip", "destination_ip", "daddr", "dst", "server_ip"]:
            if k in row_lower and row_lower[k]:
                dst_ip = str(row_lower[k])
                break

        src_port = 0
        for k in ["src_port", "sport", "source_port", "client_port"]:
            if k in row_lower and row_lower[k]:
                try:
                    src_port = int(float(row_lower[k]))
                    break
                except (ValueError, TypeError):
                    pass

        dst_port = 0
        for k in ["dst_port", "dsport", "destination_port", "dport", "server_port"]:
            if k in row_lower and row_lower[k]:
                try:
                    dst_port = int(float(row_lower[k]))
                    break
                except (ValueError, TypeError):
                    pass

        proto = "TCP"
        for k in ["proto", "protocol", "transport"]:
            if k in row_lower and row_lower[k]:
                proto = str(row_lower[k]).upper()
                break

        net_ctx = None
        if src_ip or dst_ip or dst_port > 0:
            net_ctx = NetworkContext(
                src_ip=src_ip or "0.0.0.0",
                dst_ip=dst_ip or "0.0.0.0",
                src_port=src_port,
                dst_port=dst_port,
                protocol=proto,
            )

        # Heuristic host context extraction
        host_ctx = None
        hostname = None
        for k in ["hostname", "host", "computer_name", "endpoint", "reported_host"]:
            if k in row_lower and row_lower[k]:
                hostname = str(row_lower[k])
                break
        if hostname:
            host_ctx = HostContext(
                hostname=hostname,
                process_name=str(row_lower.get("process", row_lower.get("process_name", ""))),
                username=str(row_lower.get("user", row_lower.get("username", ""))),
            )

        # Timestamp heuristic
        ts_val = "1970-01-01T00:00:00Z"
        for k in ["timestamp", "time", "date", "datetime", "stime", "ts"]:
            if k in row_lower and row_lower[k]:
                ts_val = str(row_lower[k])
                break

        is_attack = False
        if label_val and label_val.lower() not in ("normal", "benign", "0", "false", "clean", "none", "unknown"):
            is_attack = True

        return UnifiedSecurityEvent(
            event_uid=f"EVD-GEN-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=ts_val,
            telemetry_type=cls.telemetry_type,
            source_dataset_id=dataset_id,
            source_record_id=f"row_{record_idx}",
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            host=host_ctx,
            severity="high" if is_attack else "low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        return {
            "source": "Custom Analyst-Provided Telemetry",
            "source_url": "Local Workbench File",
            "citation": "EVIDENCEOS Extensible Dataset Architecture",
            "version": "1.0.0",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "Generic Tabular Record",
        }
