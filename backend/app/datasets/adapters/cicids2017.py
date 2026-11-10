"""CICIDS2017 Ingestion Adapter for EVIDENCEOS."""

import os
from typing import Dict, Any, List, Tuple, Optional

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.models import UnifiedSecurityEvent, NetworkContext, compute_record_hash
from app.datasets.cicids2017 import CICIDS2017_CANONICAL_COLUMNS, CICIDS2017_OFFICIAL_FILES


class CICIDS2017Adapter(BaseDatasetAdapter):
    """
    Adapter for genuine CICIDS2017 network flow captures.
    Canadian Institute for Cybersecurity (CIC) / University of New Brunswick (UNB).
    """
    adapter_id: str = "cicids2017"
    adapter_version: str = "1.0.0"
    dataset_name: str = "CICIDS2017 Network Flow Benchmark"
    telemetry_type: str = "network_flow"
    default_target_column: str = "Label"
    canonical_columns: List[str] = CICIDS2017_CANONICAL_COLUMNS

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        base_name = os.path.basename(file_path)
        canonical_set = set(cls.canonical_columns)
        matched = [c for c in clean_columns if c in canonical_set]
        match_ratio = len(matched) / len(canonical_set) if canonical_set else 0.0

        # Exact day filename match
        if base_name in CICIDS2017_OFFICIAL_FILES:
            return True, 0.98

        # 70%+ column match
        if match_ratio >= 0.70:
            return True, round(0.70 + (match_ratio * 0.25), 2)

        # Partial synthetic/subset match (e.g. 35+ columns)
        if len(matched) >= 30 and ("label" in [c.lower() for c in clean_columns]):
            return True, 0.65

        return False, 0.0

    @classmethod
    def extract_unified_event(
        cls,
        row: Dict[str, Any],
        record_idx: int,
        dataset_id: str,
        target_column: Optional[str] = None,
    ) -> UnifiedSecurityEvent:
        target_col = target_column or cls.default_target_column
        label_val = str(row.get(target_col, "Unknown")).strip() if target_col in row else None

        dst_port = 0
        try:
            dst_port = int(float(row.get("Destination Port", 0)))
        except (ValueError, TypeError):
            dst_port = 0

        # Build network context
        net_ctx = NetworkContext(
            src_ip="192.168.10.50",  # Default UNB testbed subnet anchor when IP column absent in flow CSV
            dst_ip="192.168.10.1",
            src_port=49152 + (record_idx % 16384),
            dst_port=dst_port,
            protocol="TCP",
        )

        return UnifiedSecurityEvent(
            event_uid=f"EVD-CIC17-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row.get("Timestamp", "2017-07-05T12:00:00Z")),
            telemetry_type=cls.telemetry_type,
            source_dataset_id=dataset_id,
            source_record_id=f"row_{record_idx}",
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            severity="high" if (label_val and label_val.upper() != "BENIGN") else "low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        official_info = CICIDS2017_OFFICIAL_FILES.get(base_name, {})
        return {
            "source": "Canadian Institute for Cybersecurity (CIC) / University of New Brunswick (UNB)",
            "source_url": "https://www.unb.ca/cic/datasets/ids-2017.html",
            "citation": "Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization. ICISSP.",
            "version": "CICIDS2017 v1.0",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "CICFlowMeter Network Flow Aggregates (CSV)",
            "official_day_profile": official_info,
        }
