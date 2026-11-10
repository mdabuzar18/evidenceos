"""ToN_IoT Ingestion Adapter for EVIDENCEOS.

UNSW Canberra Cyber (Al-Zewairi, Moustafa, et al., 2021).
Multi-modal telemetry benchmark: Network traffic, IoT/IIoT sensors, and Host OS audit logs.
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


TON_IOT_ATTACK_TYPES: List[str] = [
    "normal", "scanning", "dos", "ddos", "ransomware",
    "backdoor", "injection", "xss", "password", "mitm"
]

TON_IOT_NETWORK_COLUMNS: List[str] = [
    "ts", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service",
    "duration", "src_bytes", "dst_bytes", "conn_state", "missed_bytes",
    "src_pkts", "src_ip_bytes", "dst_pkts", "dst_ip_bytes", "dns_query",
    "dns_qclass", "dns_qtype", "dns_rcode", "http_trans_depth", "http_method",
    "http_uri", "http_version", "http_request_body_len", "http_response_body_len",
    "http_status_code", "label", "type"
]

TON_IOT_MODBUS_COLUMNS: List[str] = [
    "ts", "date", "time", "FC1_Read_Input_Register", "FC2_Read_Discrete_Inputs",
    "FC3_Read_Holding_Register", "FC4_Read_Coil", "label", "type"
]

TON_IOT_TELEMETRY_COLUMNS: List[str] = [
    "ts", "date", "time", "temperature", "humidity", "light", "motion",
    "co", "smoke", "temp_condition", "label", "type"
]

TON_IOT_LINUX_COLUMNS: List[str] = [
    "ts", "date", "time", "pid", "cpu_usage", "memory_usage", "process_name",
    "label", "type"
]

TON_IOT_WINDOWS_COLUMNS: List[str] = [
    "ts", "date", "time", "EventID", "TaskCategory", "Opcode", "Level",
    "Keywords", "label", "type"
]


class ToNIoTAdapter(BaseDatasetAdapter):
    """
    Adapter for multi-modal ToN_IoT datasets (UNSW Canberra Cyber).
    Handles Network flows, IoT/IIoT sensor readings, and Host OS telemetry without flattening.
    """
    adapter_id: str = "ton_iot"
    adapter_version: str = "1.0.0"
    dataset_name: str = "ToN_IoT Multi-Modal Telemetry Benchmark"
    telemetry_type: str = "iot_telemetry"
    default_target_column: str = "type"
    canonical_columns: List[str] = TON_IOT_NETWORK_COLUMNS

    @classmethod
    def detect_modality(cls, columns: List[str]) -> str:
        """Determines the specific sub-modality of a ToN_IoT file."""
        col_set = {c.lower() for c in columns}
        if any("fc1_read" in c for c in col_set) or "fc4_read_coil" in col_set:
            return "iot_modbus"
        if any(c in col_set for c in ["temperature", "humidity", "light", "smoke", "temp_condition"]):
            return "iot_telemetry"
        if "process_name" in col_set or "cpu_usage" in col_set:
            return "host_linux"
        if "eventid" in col_set or "taskcategory" in col_set:
            return "host_windows"
        if "src_ip" in col_set and "dst_ip" in col_set:
            return "network_flow"
        return "network_flow"

    @classmethod
    def can_handle(cls, file_path: str, clean_columns: List[str]) -> Tuple[bool, float]:
        base_name = os.path.basename(file_path).lower()
        clean_lower = [c.lower() for c in clean_columns]

        if "ton_iot" in base_name or "toni_iot" in base_name or "toniot" in base_name:
            return True, 0.98

        # Target indicators: 'label' and 'type' together with IoT/telemetry features
        has_ton_targets = "label" in clean_lower and "type" in clean_lower

        modality = cls.detect_modality(clean_columns)
        if has_ton_targets:
            if modality in ("iot_modbus", "iot_telemetry"):
                return True, 0.95
            if modality in ("host_linux", "host_windows"):
                return True, 0.92
            if "conn_state" in clean_lower or "dns_query" in clean_lower:
                return True, 0.94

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

        label_val = str(row_lower.get(target_col, row_lower.get("type", row_lower.get("label", "normal")))).strip()
        if not label_val or label_val.lower() in ("nan", "none", ""):
            label_val = "normal"

        is_attack = False
        if "label" in row_lower and str(row_lower["label"]).strip() == "1":
            is_attack = True
        elif label_val.lower() not in ("normal", "benign", "0"):
            is_attack = True

        cols = list(row.keys())
        modality = cls.detect_modality(cols)

        net_ctx = None
        host_ctx = None
        iot_ctx = None

        if modality == "network_flow":
            src_ip = str(row_lower.get("src_ip", "192.168.1.190"))
            dst_ip = str(row_lower.get("dst_ip", "192.168.1.1"))
            try:
                src_port = int(float(row_lower.get("src_port", 0)))
            except (ValueError, TypeError):
                src_port = 0
            try:
                dst_port = int(float(row_lower.get("dst_port", 0)))
            except (ValueError, TypeError):
                dst_port = 0
            proto = str(row_lower.get("proto", "tcp")).upper()
            net_ctx = NetworkContext(
                src_ip=src_ip, dst_ip=dst_ip,
                src_port=src_port, dst_port=dst_port,
                protocol=proto
            )
        elif modality in ("iot_modbus", "iot_telemetry"):
            device_id = str(row_lower.get("device_id", f"ton-iot-sensor-{(record_idx % 8) + 1}"))
            sensor_type = "modbus_plc" if modality == "iot_modbus" else "environmental"
            iot_ctx = IoTContext(
                device_id=device_id,
                device_type=sensor_type,
                protocol="Modbus" if modality == "iot_modbus" else "MQTT",
                sensor_readings={
                    k: v for k, v in row.items()
                    if k.lower() not in ("ts", "date", "time", "label", "type")
                }
            )
        elif modality in ("host_linux", "host_windows"):
            os_name = "Linux" if modality == "host_linux" else "Windows"
            hostname = str(row_lower.get("hostname", f"ton-host-{os_name.lower()}-01"))
            pid_val = None
            try:
                pid_val = int(float(row_lower.get("pid", 0)))
            except (ValueError, TypeError):
                pid_val = None
            host_ctx = HostContext(
                hostname=hostname,
                os=os_name,
                process_name=str(row_lower.get("process_name", row_lower.get("taskcategory", "auditd"))),
                process_id=pid_val,
                username=str(row_lower.get("user", "root" if os_name == "Linux" else "SYSTEM")),
            )

        telemetry_mapped = "network_flow" if modality == "network_flow" else ("host_log" if "host" in modality else "iot_telemetry")

        return UnifiedSecurityEvent(
            event_uid=f"EVD-TONIOT-{dataset_id[:8]}-{record_idx:06d}",
            timestamp=str(row_lower.get("ts", row_lower.get("time", "2021-04-12T12:00:00Z"))),
            telemetry_type=telemetry_mapped,
            source_dataset_id=dataset_id,
            source_record_id=f"row_{record_idx}",
            ground_truth_label=label_val,
            model_prediction=None,
            content_hash=compute_record_hash(row),
            raw_features=dict(row),
            network=net_ctx,
            host=host_ctx,
            iot=iot_ctx,
            severity="high" if is_attack else "low",
        )

    @classmethod
    def get_provenance_metadata(cls, file_path: str) -> Dict[str, Any]:
        base_name = os.path.basename(file_path)
        return {
            "source": "UNSW Canberra Cyber",
            "source_url": "https://research.unsw.edu.au/projects/toniot-datasets",
            "citation": "Al-Zewairi, M., Moustafa, N., et al. (2021). ToN_IoT: A Comprehensive New Dataset for Heterogeneous Telemetry and Evaluation of IoT/IIoT Security. IEEE Transactions on Intelligent Transportation Systems.",
            "version": "ToN_IoT v1.0",
            "is_synthetic": "synthetic" in base_name.lower() or "sample" in base_name.lower(),
            "telemetry_format": "Multi-Modal IoT / Bro-Zeek / OS Audit Logs (CSV)",
            "known_attack_types": TON_IOT_ATTACK_TYPES,
        }
