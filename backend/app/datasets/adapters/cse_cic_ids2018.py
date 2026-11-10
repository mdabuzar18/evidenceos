"""CSE-CIC-IDS2018 Ingestion Adapter for EVIDENCEOS.

Communications Security Establishment (CSE) & Canadian Institute for Cybersecurity (CIC).
AWS cloud network traffic benchmark with 80 flow features.
"""

import os
from typing import Dict, Any, List, Tuple, Optional

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.models import UnifiedSecurityEvent, NetworkContext, compute_record_hash


# Canonical 80 features of CSE-CIC-IDS2018
CSE_CIC_IDS2018_CANONICAL_COLUMNS: List[str] = [
    "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts",
    "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Fwd Pkt Len Max",
    "Fwd Pkt Len Min", "Fwd Pkt Len Mean", "Fwd Pkt Len Std", "Bwd Pkt Len Max",
    "Bwd Pkt Len Min", "Bwd Pkt Len Mean", "Bwd Pkt Len Std", "Flow Byts/s",
    "Flow Pkts/s", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Tot", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s", "Bwd Pkts/s", "Pkt Len Min",
    "Pkt Len Max", "Pkt Len Mean", "Pkt Len Std", "Pkt Len Var", "FIN Flag Cnt",
    "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt", "URG Flag Cnt",
    "CWE Flag Count", "ECE Flag Cnt", "Down/Up Ratio", "Pkt Size Avg",
    "Fwd Seg Size Avg", "Bwd Seg Size Avg", "Fwd Byts/b Avg", "Fwd Pkts/b Avg",
    "Fwd Blk Rate Avg", "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg",
    "Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts",
    "Init Fwd Win Byts", "Init Bwd Win Byts", "Fwd Act Data Pkts", "Fwd Seg Size Min",
    "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean",
    "Idle Std", "Idle Max", "Idle Min", "Label"
]

CSE_CIC_IDS2018_OFFICIAL_FILES: Dict[str, Dict[str, str]] = {
    "02-14-2018.csv": {"day": "Wednesday", "attacks": "FTP-BruteForce, SSH-Bruteforce"},
    "02-15-2018.csv": {"day": "Thursday", "attacks": "DoS-GoldenEye, DoS-Slowloris"},
    "02-16-2018.csv": {"day": "Friday", "attacks": "DoS-SlowHTTPTest, DoS-Hulk"},
    "02-20-2018.csv": {"day": "Tuesday", "attacks": "DDoS-LOIC-HTTP, DDoS-HOIC"},
    "02-21-2018.csv": {"day": "Wednesday", "attacks": "DDOS-LOIC-UDP, Benign"},
    "02-22-2018.csv": {"day": "Thursday", "attacks": "Brute Force -Web, Brute Force -XSS, SQL Injection"},
    "02-23-2018.csv": {"day": "Friday", "attacks": "Brute Force -Web, Brute Force -XSS, SQL Injection"},
    "02-28-2018.csv": {"day": "Wednesday", "attacks": "Infiltration"},
    "03-01-2018.csv": {"day": "Thursday", "attacks": "Infiltration"},
    "03-02-2018.csv": {"day": "Friday", "attacks": "Botnet"},
}


class CSECICIDS2018Adapter(BaseDatasetAdapter):
    """
    Adapter for genuine CSE-CIC-IDS2018 AWS Cloud Intrusion captures.
    Communications Security Establishment (CSE) and the Canadian Institute for Cybersecurity (CIC).
    """
    adapter_id: str = "cse_cic_ids2018"
    adapter_version: str = "1.0.0"
    dataset_name: str = "CSE-CIC-IDS2018 AWS Cloud Intrusion Benchmark"
    telemetry_type: str = "network_flow"
    default_target_column: str = "Label"
    canonical_columns: List[str] = CSE_CIC_IDS2018_CANONICAL_COLUMNS

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        base_name = os.path.basename(file_path)
        canonical_set = set(cls.canonical_columns)
        matched = [c for c in clean_columns if c in canonical_set]
        match_ratio = len(matched) / len(canonical_set) if canonical_set else 0.0

        # Exact official date filename match
        if base_name in CSE_CIC_IDS2018_OFFICIAL_FILES:
            return True, 0.99

        # Specific CSE-CIC-IDS2018 features distinguishing it from 2017:
        # e.g., 'Dst Port' (vs 'Destination Port' in 2017), 'Tot Fwd Pkts' (vs 'Total Fwd Packets' in 2017)
        has_2018_markers = "Dst Port" in clean_columns and "Tot Fwd Pkts" in clean_columns

        if has_2018_markers and match_ratio >= 0.60:
            return True, round(0.75 + (match_ratio * 0.24), 2)

        if match_ratio >= 0.70:
            return True, round(0.70 + (match_ratio * 0.25), 2)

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
            dst_port = int(float(row.get("Dst Port", 0)))
        except (ValueError, TypeError):
            dst_port = 0

        proto_val = str(row.get("Protocol", "TCP")).strip()
        proto_map = {"6": "TCP", "17": "UDP", "0": "HOPOPT"}
        proto_str = proto_map.get(proto_val, proto_val)

        net_ctx = NetworkContext(
            src_ip="172.31.0.10",  # AWS EC2 VPC private subnet anchor
            dst_ip="18.218.115.0", # AWS victim elastic IP subnet anchor
            src_port=49152 + (record_idx % 16384),
            dst_port=dst_port,
            protocol=proto_str,
        )

        return UnifiedSecurityEvent(
            event_uid=f"EVD-CSE18-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row.get("Timestamp", "2018-02-15T10:00:00Z")),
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
        official_info = CSE_CIC_IDS2018_OFFICIAL_FILES.get(base_name, {})
        return {
            "source": "Communications Security Establishment (CSE) & Canadian Institute for Cybersecurity (CIC)",
            "source_url": "https://www.unb.ca/cic/datasets/ids-2018.html",
            "citation": "Sharafaldin, I., et al. (2018). Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy. IEEE 53rd Carnahan Conference on Security Technology.",
            "version": "CSE-CIC-IDS2018 v1.0",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "AWS VPC CICFlowMeter-V3 Aggregates (CSV)",
            "official_day_profile": official_info,
        }
