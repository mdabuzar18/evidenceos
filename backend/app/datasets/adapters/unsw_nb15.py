"""UNSW-NB15 Ingestion Adapter for EVIDENCEOS.

Australian Centre for Cyber Security (ACCS).
Comprehensive modern network intrusion dataset with 49 flow/protocol features.
"""

import os
from typing import Dict, Any, List, Tuple, Optional

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.models import UnifiedSecurityEvent, NetworkContext, compute_record_hash


# Full 49-feature schema from UNSW-NB15 raw CSVs
UNSW_NB15_CANONICAL_COLUMNS: List[str] = [
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes",
    "dbytes", "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload",
    "Spkts", "Dpkts", "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz",
    "trans_depth", "res_bdy_len", "Sjit", "Djit", "Stime", "Ltime", "Sintpkt",
    "Dintpkt", "tcprtt", "synack", "ackdat", "is_sm_ips_ports", "ct_state_ttl",
    "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd", "ct_srv_src", "ct_srv_dst",
    "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm",
    "ct_dst_src_ltm", "attack_cat", "label"
]

# Standard training/testing split feature variants
UNSW_NB15_SPLIT_COLUMNS: List[str] = [
    "id", "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss", "sinpkt", "dinpkt",
    "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt", "synack", "ackdat",
    "smean", "dmean", "trans_depth", "response_body_len", "ct_srv_src", "ct_state_ttl",
    "ct_dst_ltm", "ct_src_dport_ltm", "ct_dst_sport_ltm", "ct_dst_src_ltm",
    "is_ftp_login", "ct_ftp_cmd", "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst",
    "is_sm_ips_ports", "attack_cat", "label"
]

UNSW_NB15_ATTACK_CATEGORIES: List[str] = [
    "Normal", "Fuzzers", "Analysis", "Backdoors", "DoS",
    "Exploits", "Generic", "Reconnaissance", "Shellcode", "Worms"
]


class UNSWNB15Adapter(BaseDatasetAdapter):
    """
    Adapter for genuine UNSW-NB15 network flow records.
    Australian Centre for Cyber Security (ACCS) / UNSW Canberra.
    """
    adapter_id: str = "unsw_nb15"
    adapter_version: str = "1.0.0"
    dataset_name: str = "UNSW-NB15 Network Intrusion Benchmark"
    telemetry_type: str = "network_flow"
    default_target_column: str = "attack_cat"
    canonical_columns: List[str] = UNSW_NB15_CANONICAL_COLUMNS

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        base_name = os.path.basename(file_path).lower()
        clean_lower = [c.lower() for c in clean_columns]

        # Check for explicit filename markers
        if "unsw" in base_name or "nb15" in base_name:
            return True, 0.98

        # Check canonical match
        canonical_lower = {c.lower() for c in cls.canonical_columns}
        matched = [c for c in clean_lower if c in canonical_lower]
        match_ratio = len(matched) / len(canonical_lower)

        # Distinguishing features of UNSW-NB15:
        # 'attack_cat', 'ct_state_ttl', 'is_sm_ips_ports', 'sttl', 'dttl'
        has_unsw_markers = "attack_cat" in clean_lower and ("ct_state_ttl" in clean_lower or "is_sm_ips_ports" in clean_lower)

        if has_unsw_markers:
            return True, 0.95

        if match_ratio >= 0.60:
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
        row_lower = {k.lower(): v for k, v in row.items()}
        target_col = (target_column or cls.default_target_column).lower()

        label_val = str(row_lower.get(target_col, row_lower.get("attack_cat", row_lower.get("label", "Unknown")))).strip()
        # Clean null or whitespace-only labels
        if not label_val or label_val.lower() in ("nan", "none", ""):
            label_val = "Normal"

        src_ip = str(row_lower.get("srcip", "149.171.126.0")).strip()
        dst_ip = str(row_lower.get("dstip", "175.45.176.0")).strip()
        
        src_port = 0
        try:
            src_port = int(float(row_lower.get("sport", 0)))
        except (ValueError, TypeError):
            src_port = 49152 + (record_idx % 16384)

        dst_port = 0
        try:
            dst_port = int(float(row_lower.get("dsport", 0)))
        except (ValueError, TypeError):
            dst_port = 80

        proto = str(row_lower.get("proto", "tcp")).upper()

        net_ctx = NetworkContext(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=proto,
        )

        # Binary label check or attack_cat check
        is_attack = False
        if "label" in row_lower and str(row_lower["label"]).strip() == "1":
            is_attack = True
        elif label_val.lower() not in ("normal", "benign", "0"):
            is_attack = True

        return UnifiedSecurityEvent(
            event_uid=f"EVD-UNSW15-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row_lower.get("stime", "2015-01-22T00:00:00Z")),
            telemetry_type=cls.telemetry_type,
            source_dataset_id=dataset_id,
            source_record_id=f"row_{record_idx}",
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            severity="high" if is_attack else "low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        return {
            "source": "Australian Centre for Cyber Security (ACCS) / UNSW Canberra",
            "source_url": "https://research.unsw.edu.au/projects/unsw-nb15-dataset",
            "citation": "Moustafa, N., & Slay, J. (2015). UNSW-NB15: a comprehensive dataset for network intrusion detection systems. MilCIS.",
            "version": "UNSW-NB15 v1.0",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "Synthetic IXIA PerfectStorm Flow Captures (CSV)",
            "known_attack_categories": UNSW_NB15_ATTACK_CATEGORIES,
        }
