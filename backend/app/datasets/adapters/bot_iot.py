"""Bot-IoT Ingestion Adapter for EVIDENCEOS.

UNSW Canberra Cyber (Koroniotis, Moustafa, et al., 2019).
Large-scale smart-home IoT network flow benchmark with Argus extraction.
"""

import os
from typing import Dict, Any, List, Tuple, Optional

from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.models import UnifiedSecurityEvent, NetworkContext, IoTContext, compute_record_hash


BOT_IOT_CANONICAL_COLUMNS: List[str] = [
    "pkSeqID", "stime", "flgs", "flgs_number", "proto", "proto_number",
    "saddr", "sport", "daddr", "dport", "pkts", "bytes", "state", "state_number",
    "ltime", "seq", "dur", "mean", "stddev", "sum", "min", "max", "spkts", "dpkts",
    "sbytes", "dbytes", "rate", "srate", "drate", "TnBPSrcIP", "TnBPDstIP",
    "TnP_PSrcIP", "TnP_PDstIP", "TnP_PerProto", "TnP_Per_Dport", "AR_P_Proto_P_SrcIP",
    "AR_P_Proto_P_DstIP", "N_IN_Conn_P_DstIP", "N_IN_Conn_P_SrcIP", "AR_P_Proto_P_Sport",
    "AR_P_Proto_P_Dport", "attack", "category", "subcategory"
]

BOT_IOT_CATEGORIES: List[str] = [
    "Normal", "DDoS", "DoS", "Reconnaissance", "Theft"
]

BOT_IOT_SUBCATEGORIES: List[str] = [
    "Normal", "HTTP", "TCP", "UDP", "OS_Fingerprint", "Service_Scan",
    "Keylogging", "Data_Exfiltration"
]


class BotIoTAdapter(BaseDatasetAdapter):
    """
    Adapter for genuine Bot-IoT smart-home network captures.
    UNSW Canberra Cyber (Koroniotis et al.).
    """
    adapter_id: str = "bot_iot"
    adapter_version: str = "1.0.0"
    dataset_name: str = "Bot-IoT Smart-Home Network Benchmark"
    telemetry_type: str = "network_flow"
    default_target_column: str = "category"
    canonical_columns: List[str] = BOT_IOT_CANONICAL_COLUMNS

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        base_name = os.path.basename(file_path).lower()
        clean_lower = [c.lower() for c in clean_columns]

        if "bot_iot" in base_name or "botiot" in base_name:
            return True, 0.98

        # Canonical match
        canonical_lower = {c.lower() for c in cls.canonical_columns}
        matched = [c for c in clean_lower if c in canonical_lower]
        match_ratio = len(matched) / len(canonical_lower)

        # Distinguishing markers of Bot-IoT:
        # 'pkseqid', 'saddr', 'daddr', 'category', 'subcategory', 'attack'
        has_bot_markers = ("category" in clean_lower and "subcategory" in clean_lower and "attack" in clean_lower)
        if has_bot_markers and ("saddr" in clean_lower or "pkseqid" in clean_lower):
            return True, 0.96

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

        label_val = str(row_lower.get(target_col, row_lower.get("category", row_lower.get("attack", "Normal")))).strip()
        if not label_val or label_val.lower() in ("nan", "none", ""):
            label_val = "Normal"

        is_attack = False
        if "attack" in row_lower and str(row_lower["attack"]).strip() == "1":
            is_attack = True
        elif label_val.lower() not in ("normal", "benign", "0"):
            is_attack = True

        src_ip = str(row_lower.get("saddr", "192.168.100.147")).strip()
        dst_ip = str(row_lower.get("daddr", "192.168.100.3")).strip()

        src_port = 0
        try:
            src_port = int(float(row_lower.get("sport", 0)))
        except (ValueError, TypeError):
            src_port = 0

        dst_port = 0
        try:
            dst_port = int(float(row_lower.get("dport", 0)))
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

        iot_ctx = IoTContext(
            device_id=f"bot-node-{src_ip.replace('.', '-')}",
            device_type="smart_home_gateway",
            protocol=proto,
            sensor_readings={
                "subflow_rate": row_lower.get("rate", 0),
                "subcategory": row_lower.get("subcategory", "Normal"),
            }
        )

        return UnifiedSecurityEvent(
            event_uid=f"EVD-BOTIOT-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row_lower.get("stime", "2019-05-10T00:00:00Z")),
            telemetry_type=cls.telemetry_type,
            source_dataset_id=dataset_id,
            source_record_id=f"row_{record_idx}",
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            iot=iot_ctx,
            severity="high" if is_attack else "low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        return {
            "source": "UNSW Canberra Cyber",
            "source_url": "https://research.unsw.edu.au/projects/bot-iot-dataset",
            "citation": "Koroniotis, N., Moustafa, N., et al. (2019). Towards the Development of Realistic Botnet Dataset in the Internet of Things for Network Forensic Analytics. Future Generation Computer Systems.",
            "version": "Bot-IoT v1.0",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "Argus Flow Records in Smart-Home Environment (CSV)",
            "known_categories": BOT_IOT_CATEGORIES,
            "known_subcategories": BOT_IOT_SUBCATEGORIES,
        }
