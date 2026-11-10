"""Unified Data Models, Schema Inspection Results, and Event Representation for EVIDENCEOS."""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional


def compute_schema_hash(columns: List[str], data_types: Optional[Dict[str, str]] = None) -> str:
    """
    Computes a deterministic, stable SHA-256 hash representing a feature schema.
    Order-preserving and invariant to irrelevant trailing/leading spaces.
    """
    clean_cols = [c.strip().lower() for c in columns]
    payload = {
        "columns": clean_cols,
        "dtypes": {k.strip().lower(): str(v).strip().lower() for k, v in (data_types or {}).items()},
    }
    canon = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def compute_record_hash(record: Dict[str, Any]) -> str:
    """
    Computes a canonical SHA-256 digest over a single source record.
    Keys are sorted, numbers normalized, nulls explicitly preserved.
    """
    clean_rec = {}
    for k, v in sorted(record.items()):
        # Handle nan and inf cleanly in canonicalization
        if v is None:
            clean_rec[k] = None
        elif isinstance(v, float) and (v != v):  # NaN check
            clean_rec[k] = "NaN"
        elif isinstance(v, float) and (v == float("inf")):
            clean_rec[k] = "Infinity"
        elif isinstance(v, float) and (v == float("-inf")):
            clean_rec[k] = "-Infinity"
        else:
            clean_rec[k] = v
    canon = json.dumps(clean_rec, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return f"sha256-{hashlib.sha256(canon.encode('utf-8')).hexdigest()}"


@dataclass
class TargetCandidate:
    column_name: str
    confidence: float
    reason: str
    cardinality: int
    sample_values: List[str] = field(default_factory=list)


@dataclass
class SchemaInspectionResult:
    detected_format: str                     # csv, tsv, json, jsonl, zeek, pcap, pcapng, unknown
    is_binary_packet_capture: bool
    encoding: str
    row_count_estimate: int
    column_count: int
    raw_columns: List[str]
    clean_columns: List[str]
    feature_schema_hash: str
    data_types: Dict[str, str]
    missing_counts: Dict[str, int]
    infinity_counts: Dict[str, int]
    duplicate_count: int
    recommended_adapter_id: str
    recommended_adapter_name: str
    adapter_confidence: float
    target_candidate_suggestions: List[TargetCandidate] = field(default_factory=list)
    suggested_target_column: Optional[str] = None
    telemetry_type: str = "network_flow"
    is_supported: bool = True
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class NetworkContext:
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None


@dataclass
class HostContext:
    hostname: Optional[str] = None
    os: Optional[str] = None
    os_name: Optional[str] = None
    user_id: Optional[str] = None
    username: Optional[str] = None
    process_name: Optional[str] = None
    process_pid: Optional[int] = None
    process_id: Optional[int] = None
    parent_process: Optional[str] = None
    command_line: Optional[str] = None


@dataclass
class IoTContext:
    device_id: Optional[str] = None
    device_type: Optional[str] = None       # sensor, actuator, gateway, plc
    protocol_type: Optional[str] = None     # mqtt, modbus, coap, zigbee
    protocol: Optional[str] = None          # alias for protocol_type
    topic_or_address: Optional[str] = None  # MQTT topic or Modbus register address
    function_code: Optional[str] = None     # Modbus function code or action
    sensor_values: Dict[str, Any] = field(default_factory=dict)
    sensor_readings: Dict[str, Any] = field(default_factory=dict)  # alias for sensor_values


@dataclass
class UnifiedSecurityEvent:
    event_uid: str
    timestamp: str
    telemetry_type: str                     # network_flow, host_log, iot_telemetry, zeek_log, pcap
    source_dataset_id: str
    source_record_id: str                   # row index or log offset
    ground_truth_label: Optional[str]
    model_prediction: Optional[str]
    content_hash: str                       # Cryptographic SHA-256 of raw data
    raw_features: Dict[str, Any]            # 100% verbatim original attributes
    network: Optional[NetworkContext] = None
    host: Optional[HostContext] = None
    iot: Optional[IoTContext] = None
    observed_domain: Optional[str] = None
    severity: str = "medium"


@dataclass
class FeatureIntersectionReport:
    source_dataset_name: str
    target_dataset_name: str
    source_columns: List[str]
    target_columns: List[str]
    exact_shared_features: List[str]
    semantic_mapped_features: Dict[str, str] = field(default_factory=dict)
    missing_in_target: List[str] = field(default_factory=list)
    missing_in_source: List[str] = field(default_factory=list)
    coverage_ratio: float = 0.0
    compatibility_verdict: str = "incompatible"  # fully_compatible, partial_intersection, incompatible
    compatibility_warnings: List[str] = field(default_factory=list)

    @property
    def common_columns(self) -> List[str]:
        return self.exact_shared_features

    @property
    def only_in_a(self) -> List[str]:
        return self.missing_in_target

    @property
    def only_in_b(self) -> List[str]:
        return self.missing_in_source

    @property
    def jaccard_similarity(self) -> float:
        union_len = len(set(self.source_columns).union(set(self.target_columns)))
        return round(len(self.exact_shared_features) / max(1, union_len), 3)

    @classmethod
    def compute(
        cls,
        dataset_a_name: str,
        dataset_a_columns: List[str],
        dataset_b_name: str,
        dataset_b_columns: List[str],
    ) -> "FeatureIntersectionReport":
        set_a = set(dataset_a_columns)
        set_b = set(dataset_b_columns)
        shared = sorted(list(set_a.intersection(set_b)))
        only_a = sorted(list(set_a - set_b))
        only_b = sorted(list(set_b - set_a))
        coverage = len(shared) / max(1, len(set_a))
        if coverage == 1.0:
            verdict = "fully_compatible"
        elif coverage >= 0.50:
            verdict = "partial_intersection"
        else:
            verdict = "incompatible"
        warnings = []
        if verdict == "incompatible":
            warnings.append(f"Datasets '{dataset_a_name}' and '{dataset_b_name}' share only {len(shared)} features. Do not attempt direct model transfer.")
        return cls(
            source_dataset_name=dataset_a_name,
            target_dataset_name=dataset_b_name,
            source_columns=dataset_a_columns,
            target_columns=dataset_b_columns,
            exact_shared_features=shared,
            missing_in_target=only_a,
            missing_in_source=only_b,
            coverage_ratio=round(coverage, 3),
            compatibility_verdict=verdict,
            compatibility_warnings=warnings,
        )
