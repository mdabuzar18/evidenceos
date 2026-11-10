"""Comprehensive Unit and Integration Tests for Universal Dataset Architecture.

Validates:
1. Universal Schema Sniffer across CSV, TSV, JSON, JSONL, Zeek, PCAP, PCAPNG.
2. Target candidate detection and confidence scoring.
3. All 8 dataset adapters (CICIDS2017, CSE-CIC-IDS2018, UNSW-NB15, ToN_IoT, Bot-IoT, Zeek, PCAP, Generic).
4. Zero-feature-fabrication policy and cross-dataset feature intersection analysis.
5. SQLite persistence with adapter metadata and stable schema hashing.
6. REST API endpoints (/adapters/registry, /inspect-file, /import-universal).
"""

import os
import json
import struct
import tempfile
import pytest
import numpy as np
import pandas as pd
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.database.session import Base, get_db
from app.database.migrations import run_sqlite_migrations
from app.models.entities import Dataset
from app.datasets.models import (
    UnifiedSecurityEvent,
    NetworkContext,
    HostContext,
    IoTContext,
    FeatureIntersectionReport,
    compute_schema_hash,
    compute_record_hash,
)
from app.datasets.sniffer import SchemaSniffer
from app.datasets.adapters.registry import DatasetAdapterRegistry
from app.datasets.adapters.base import BaseDatasetAdapter
from app.datasets.adapters.cicids2017 import CICIDS2017Adapter
from app.datasets.adapters.cse_cic_ids2018 import CSECICIDS2018Adapter
from app.datasets.adapters.unsw_nb15 import UNSWNB15Adapter
from app.datasets.adapters.ton_iot import ToNIoTAdapter
from app.datasets.adapters.bot_iot import BotIoTAdapter
from app.datasets.adapters.pcap_zeek import ZeekLogAdapter, PCAPBinaryAdapter
from app.datasets.adapters.generic import GenericTabularAdapter


# ---------------------------------------------------------------------------
# Test Fixtures & DB Setup
# ---------------------------------------------------------------------------

@pytest.fixture
def test_db():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    run_sqlite_migrations(engine)
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    db = TestingSessionLocal()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture
def client(test_db):
    def override_get_db():
        try:
            yield test_db
        finally:
            pass

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# 1. Schema Sniffer Multi-Format Tests
# ---------------------------------------------------------------------------

def test_sniffer_detects_empty_file():
    with tempfile.NamedTemporaryFile(suffix=".csv", delete=False) as f:
        path = f.name
    try:
        res = SchemaSniffer.inspect(path)
        assert res.detected_format == "empty"
        assert res.row_count_estimate == 0
        assert res.column_count == 0
        assert not res.is_supported
    finally:
        if os.path.exists(path):
            os.remove(path)


def test_sniffer_detects_pcap_binary_magic():
    # Write Libpcap microsecond little-endian header
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as f:
        f.write(b"\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x01\x00\x00\x00")
        path = f.name
    try:
        res = SchemaSniffer.inspect(path)
        assert res.is_binary_packet_capture is True
        assert res.detected_format.startswith("pcap")
        assert res.recommended_adapter_id == "pcap_binary"
        assert res.is_supported is True
    finally:
        if os.path.exists(path):
            os.remove(path)


def test_sniffer_detects_pcapng_magic():
    with tempfile.NamedTemporaryFile(suffix=".pcapng", delete=False) as f:
        # PCAPNG Section Header Block magic
        f.write(b"\x0a\x0d\x0d\x0a\x1c\x00\x00\x00\x4d\x3c\x2b\x1a\x01\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\x1c\x00\x00\x00")
        path = f.name
    try:
        res = SchemaSniffer.inspect(path)
        assert res.is_binary_packet_capture is True
        assert res.detected_format == "pcapng"
        assert res.recommended_adapter_id == "pcap_binary"
    finally:
        if os.path.exists(path):
            os.remove(path)


def test_sniffer_detects_zeek_tsv_headers():
    zeek_content = (
        "#separator \\x09\n"
        "#set_separator ,\n"
        "#empty_field (empty)\n"
        "#unset_field -\n"
        "#path conn\n"
        "#open 2026-03-01-12-00-00\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\tconn_state\n"
        "#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tstring\tinterval\tstring\n"
        "1540000000.00\tC12345\t192.168.1.50\t45000\t192.168.1.1\t80\ttcp\thttp\t0.05\tSF\n"
        "1540000001.00\tC12346\t192.168.1.51\t45001\t192.168.1.1\t443\ttcp\tssl\t0.12\tS0\n"
        "#close 2026-03-01-12-05-00\n"
    )
    with tempfile.NamedTemporaryFile(suffix=".log", mode="w", delete=False) as f:
        f.write(zeek_content)
        path = f.name
    try:
        res = SchemaSniffer.inspect(path)
        assert res.detected_format in ("zeek", "zeek_log")
        assert "id.orig_h" in res.clean_columns
        assert "conn_state" in res.clean_columns
        assert res.column_count == 10
        assert res.recommended_adapter_id == "zeek_log"
    finally:
        if os.path.exists(path):
            os.remove(path)


def test_sniffer_detects_json_and_jsonl():
    # JSON array
    data = [
        {"timestamp": "2026-01-01T10:00:00Z", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "label": "normal"},
        {"timestamp": "2026-01-01T10:00:01Z", "src_ip": "10.0.0.5", "dst_ip": "10.0.0.2", "label": "attack"},
    ]
    with tempfile.NamedTemporaryFile(suffix=".json", mode="w", delete=False) as f:
        json.dump(data, f)
        json_path = f.name

    # JSON Lines
    with tempfile.NamedTemporaryFile(suffix=".jsonl", mode="w", delete=False) as f:
        for item in data:
            f.write(json.dumps(item) + "\n")
        jsonl_path = f.name

    try:
        res_json = SchemaSniffer.inspect(json_path)
        assert res_json.detected_format == "json"
        assert res_json.column_count == 4
        assert res_json.suggested_target_column == "label"

        res_jsonl = SchemaSniffer.inspect(jsonl_path)
        assert res_jsonl.detected_format == "jsonl"
        assert res_jsonl.column_count == 4
        assert res_jsonl.suggested_target_column == "label"
    finally:
        if os.path.exists(json_path):
            os.remove(json_path)
        if os.path.exists(jsonl_path):
            os.remove(jsonl_path)


def test_sniffer_target_candidate_confidence():
    df = pd.DataFrame({
        "flow_duration": np.random.uniform(0.1, 100.0, size=50),  # continuous float -> confidence 0
        "src_ip": [f"192.168.1.{i}" for i in range(50)],           # high cardinality string -> confidence 0
        "protocol": ["TCP", "UDP"] * 25,                           # discrete 2 classes -> moderate
        "label": ["BENIGN"] * 40 + ["DDoS"] * 10,                 # exact target keyword + discrete -> very high
    })
    candidates = SchemaSniffer._detect_target_candidates(df)
    col_names = [c.column_name for c in candidates]

    assert "label" in col_names
    assert "flow_duration" not in col_names  # Continuous floats excluded
    assert "src_ip" not in col_names         # Unique identifiers excluded

    label_cand = next(c for c in candidates if c.column_name == "label")
    assert label_cand.confidence >= 0.90
    assert "keyword" in label_cand.reason.lower()


# ---------------------------------------------------------------------------
# 2. Dataset Adapter Registry & Matching
# ---------------------------------------------------------------------------

def test_adapter_registry_contains_all_adapters():
    adapters = DatasetAdapterRegistry.list_adapters()
    adapter_ids = [a["adapter_id"] for a in adapters]
    expected = [
        "cicids2017", "cse_cic_ids2018", "unsw_nb15", "ton_iot",
        "bot_iot", "zeek_log", "pcap_binary", "generic_tabular"
    ]
    for exp in expected:
        assert exp in adapter_ids, f"Expected adapter '{exp}' not in registry"


def test_registry_matching_cse_cic_ids2018():
    cols = ["Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "Label"]
    rec_id, rec_name, conf, tel = DatasetAdapterRegistry.match_adapter("02-14-2018.csv", cols)
    assert rec_id == "cse_cic_ids2018"
    assert conf >= 0.80
    assert tel == "network_flow"


def test_registry_matching_unsw_nb15():
    cols = ["srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "ct_state_ttl", "is_sm_ips_ports", "attack_cat", "label"]
    rec_id, rec_name, conf, tel = DatasetAdapterRegistry.match_adapter("unsw_nb15_subset.csv", cols)
    assert rec_id == "unsw_nb15"
    assert conf >= 0.85


def test_registry_matching_ton_iot():
    cols = ["ts", "date", "time", "FC1_Read_Input_Register", "FC2_Read_Discrete_Inputs", "label", "type"]
    rec_id, rec_name, conf, tel = DatasetAdapterRegistry.match_adapter("ton_iot_modbus.csv", cols)
    assert rec_id == "ton_iot"
    assert conf >= 0.85


def test_registry_matching_bot_iot():
    cols = ["pkSeqID", "saddr", "sport", "daddr", "dport", "proto", "pkts", "bytes", "attack", "category", "subcategory"]
    rec_id, rec_name, conf, tel = DatasetAdapterRegistry.match_adapter("bot_iot_data.csv", cols)
    assert rec_id == "bot_iot"
    assert conf >= 0.85


# ---------------------------------------------------------------------------
# 3. Adapter Unified Security Event Extraction
# ---------------------------------------------------------------------------

def test_cse_cic_ids2018_event_extraction():
    row = {
        "Dst Port": 80,
        "Protocol": "6",
        "Timestamp": "2018-02-15 10:30:00",
        "Flow Duration": 12000,
        "Tot Fwd Pkts": 5,
        "Tot Bwd Pkts": 6,
        "Label": "DoS-GoldenEye",
    }
    event = CSECICIDS2018Adapter.extract_unified_event(row, record_idx=1, dataset_id="cse18_test_ds")
    assert isinstance(event, UnifiedSecurityEvent)
    assert event.telemetry_type == "network_flow"
    assert event.ground_truth_label == "DoS-GoldenEye"
    assert event.severity == "high"
    assert event.network is not None
    assert event.network.dst_port == 80
    assert event.network.protocol == "TCP"
    assert event.raw_features["Label"] == "DoS-GoldenEye"


def test_unsw_nb15_event_extraction():
    row = {
        "srcip": "149.171.126.1",
        "sport": "45200",
        "dstip": "175.45.176.3",
        "dsport": "21",
        "proto": "tcp",
        "state": "FIN",
        "attack_cat": "Exploits",
        "label": 1,
    }
    event = UNSWNB15Adapter.extract_unified_event(row, record_idx=42, dataset_id="unsw_test_ds")
    assert event.ground_truth_label == "Exploits"
    assert event.severity == "high"
    assert event.network.src_ip == "149.171.126.1"
    assert event.network.dst_port == 21
    assert event.raw_features["proto"] == "tcp"


def test_ton_iot_multi_modal_extraction():
    # Modbus IoT modality
    modbus_row = {
        "ts": "1540001234",
        "date": "2021-04-12",
        "time": "12:00:00",
        "FC1_Read_Input_Register": 105,
        "FC4_Read_Coil": 1,
        "label": "1",
        "type": "injection",
    }
    ev_iot = ToNIoTAdapter.extract_unified_event(modbus_row, record_idx=3, dataset_id="ton_modbus_ds")
    assert ev_iot.iot is not None
    assert ev_iot.iot.protocol == "Modbus"
    assert ev_iot.ground_truth_label == "injection"
    assert ev_iot.severity == "high"

    # Host Linux audit modality
    host_row = {
        "ts": "1540001235",
        "pid": 1337,
        "cpu_usage": 85.5,
        "process_name": "nc",
        "user": "root",
        "label": "1",
        "type": "backdoor",
    }
    ev_host = ToNIoTAdapter.extract_unified_event(host_row, record_idx=4, dataset_id="ton_host_ds")
    assert ev_host.host is not None
    assert ev_host.host.process_id == 1337
    assert ev_host.host.process_name == "nc"
    assert ev_host.ground_truth_label == "backdoor"


def test_bot_iot_event_extraction():
    row = {
        "pkSeqID": "1001",
        "saddr": "192.168.1.100",
        "sport": "38400",
        "daddr": "192.168.1.2",
        "dport": "80",
        "proto": "tcp",
        "attack": "1",
        "category": "DDoS",
        "subcategory": "HTTP",
        "rate": 1500.5,
    }
    event = BotIoTAdapter.extract_unified_event(row, record_idx=10, dataset_id="botiot_test_ds")
    assert event.ground_truth_label == "DDoS"
    assert event.network.src_ip == "192.168.1.100"
    assert event.iot is not None
    assert event.iot.sensor_readings["subcategory"] == "HTTP"


def test_generic_tabular_zero_fabrication():
    # Analyst-provided non-standard dataset
    row = {
        "device_guid": "AABB-1122-3344",
        "custom_metric_alpha": 99.4,
        "threat_class": "Ransomware.Locky",
        "reported_host": "SEC-DESKTOP-04",
        "extra_field_unseen": "preserved_value",
    }
    event = GenericTabularAdapter.extract_unified_event(
        row, record_idx=1, dataset_id="custom_ds", target_column="threat_class"
    )
    assert event.ground_truth_label == "Ransomware.Locky"
    assert event.severity == "high"
    assert event.host is not None
    assert event.host.hostname == "SEC-DESKTOP-04"
    # Zero fabrication: check all raw fields exist unmutated
    assert event.raw_features["custom_metric_alpha"] == 99.4
    assert event.raw_features["extra_field_unseen"] == "preserved_value"
    assert "missing_fake_column" not in event.raw_features


# ---------------------------------------------------------------------------
# 4. Cross-Dataset Feature Intersection Analysis
# ---------------------------------------------------------------------------

def test_cross_dataset_feature_intersection():
    cic_cols = ["Destination Port", "Flow Duration", "Total Fwd Packets", "Label"]
    unsw_cols = ["dstip", "dsport", "dur", "Spkts", "attack_cat", "label"]

    report = FeatureIntersectionReport.compute(
        dataset_a_name="CICIDS2017",
        dataset_a_columns=cic_cols,
        dataset_b_name="UNSW-NB15",
        dataset_b_columns=unsw_cols,
    )
    # Different nomenclature produces disjoint sets, which MUST be explicitly reported
    # rather than backfilled with fake zeroes
    assert len(report.common_columns) == 0
    assert report.jaccard_similarity == 0.0
    assert len(report.only_in_a) == 4
    assert len(report.only_in_b) == 6


# ---------------------------------------------------------------------------
# 5. Database Persistence with Migration 4 Schema
# ---------------------------------------------------------------------------

def test_database_persistence_with_adapter_fields(test_db):
    sample_csv = "src_ip,dst_ip,dst_port,proto,label\n10.0.0.1,10.0.0.2,80,tcp,normal\n10.0.0.3,10.0.0.2,22,tcp,attack\n"
    with tempfile.NamedTemporaryFile(suffix=".csv", mode="w", delete=False) as f:
        f.write(sample_csv)
        path = f.name

    try:
        ds = GenericTabularAdapter.import_dataset(
            file_path=path,
            display_name="Persistence Test Dataset",
            target_column="label",
            db=test_db,
        )
        assert ds.id is not None
        assert ds.adapter_id == "generic_tabular"
        assert ds.adapter_version == "1.0.0"
        assert ds.telemetry_type == "network_flow"
        assert ds.feature_schema_hash is not None
        assert len(ds.feature_schema_hash) == 64  # SHA-256 hex string

        # Re-query from DB to verify migration column storage
        queried = test_db.query(Dataset).filter(Dataset.id == ds.id).first()
        assert queried is not None
        assert queried.adapter_id == "generic_tabular"
        assert queried.target_column == "label"
        assert queried.row_count == 2
    finally:
        if os.path.exists(path):
            os.remove(path)


# ---------------------------------------------------------------------------
# 6. REST API Ingestion Endpoints
# ---------------------------------------------------------------------------

def test_api_list_adapters(client):
    resp = client.get("/api/v1/datasets/adapters/registry")
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data, list)
    assert len(data) >= 8
    adapter_ids = [a["adapter_id"] for a in data]
    assert "cse_cic_ids2018" in adapter_ids
    assert "unsw_nb15" in adapter_ids


def test_api_inspect_file_endpoint(client):
    csv_data = "src_ip,dst_port,protocol,threat_class\n192.168.1.1,80,TCP,benign\n192.168.1.2,443,TCP,malicious\n"
    with tempfile.NamedTemporaryFile(suffix=".csv", mode="w", delete=False) as f:
        f.write(csv_data)
        path = f.name

    try:
        resp = client.post("/api/v1/datasets/inspect-file", data={"file_path": path})
        assert resp.status_code == 200
        payload = resp.json()
        assert payload["detected_format"] == "csv"
        assert payload["column_count"] == 4
        assert payload["feature_schema_hash"] is not None
        assert payload["is_supported"] is True
        assert len(payload["target_candidate_suggestions"]) > 0
    finally:
        if os.path.exists(path):
            os.remove(path)


def test_api_import_universal_endpoint(client, test_db):
    csv_data = "Dst Port,Protocol,Timestamp,Tot Fwd Pkts,Label\n80,6,2018-02-15 10:00:00,10,DoS-Slowloris\n443,6,2018-02-15 10:00:01,15,Benign\n"
    with tempfile.NamedTemporaryFile(suffix=".csv", mode="w", delete=False) as f:
        f.write(csv_data)
        path = f.name

    try:
        req_body = {
            "file_path": path,
            "display_name": "API Universal Test Import",
            "adapter_id": "cse_cic_ids2018",
            "target_column": "Label",
            "stratified_sample_size": 100,
            "random_state": 42,
        }
        resp = client.post("/api/v1/datasets/import-universal", json=req_body)
        assert resp.status_code == 201
        data = resp.json()
        assert data["adapter_id"] == "cse_cic_ids2018"
        assert data["target_column"] == "Label"
        assert data["row_count"] == 2
        assert data["feature_schema_hash"] is not None
    finally:
        if os.path.exists(path):
            os.remove(path)
