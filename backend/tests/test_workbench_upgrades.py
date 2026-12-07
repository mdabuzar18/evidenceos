import json
import os
import tempfile
from datetime import datetime, timezone

import pytest
from PySide6.QtWidgets import QApplication
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database.base import Base
from app.datasets.live_stream import LiveTelemetryTailer
from app.investigation.containment import generate_containment_actions
from app.models.entities import Alert, Dataset
from desktop.views.overview_view import OverviewView


@pytest.fixture(scope="session")
def qapp():
    inst = QApplication.instance()
    if inst is None:
        inst = QApplication([])
    return inst


@pytest.fixture
def memory_db():
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    try:
        yield session
    finally:
        session.close()
        Base.metadata.drop_all(engine)
        engine.dispose()


def test_live_telemetry_tailer_ingests_jsonl_incrementally(memory_db):
    with tempfile.TemporaryDirectory() as tmp:
        log_path = os.path.join(tmp, "eve.jsonl")
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "src_ip": "10.0.0.5",
                "src_port": 51234,
                "dest_ip": "198.51.100.22",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {"signature": "C2 Beaconing (DGA)", "severity": 1},
            }) + "\n")

        tailer = LiveTelemetryTailer(log_path, start_at_end=False)
        count1 = tailer.poll_and_ingest(memory_db)
        assert count1 == 1

        # Second poll with no new lines ingests 0
        assert tailer.poll_and_ingest(memory_db) == 0

        # Append another line
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "src_ip": "10.0.0.8",
                "dest_ip": "203.0.113.195",
                "dest_port": 22,
                "proto": "TCP",
                "attack_category": "SSH Brute Force",
                "severity": "high",
            }) + "\n")

        count2 = tailer.poll_and_ingest(memory_db)
        assert count2 == 1
        alerts = memory_db.query(Alert).all()
        assert len(alerts) == 2
        assert all(a.source_dataset_id == "live_stream:eve.jsonl" for a in alerts)


def test_generate_containment_actions_outputs_all_formats():
    actions = generate_containment_actions(
        src_ip="10.0.0.5",
        dst_ip="198.51.100.22",
        dst_port=443,
        protocol="TCP",
        attack_category="C2 Beaconing",
    )
    assert actions["target_ip"] == "198.51.100.22"
    assert "iptables" in actions["iptables"]
    assert "198.51.100.22" in actions["nftables"]
    assert "netsh advfirewall" in actions["windows_netsh"]
    assert "ip access-list extended" in actions["cisco_acl"]
    stix = json.loads(actions["stix_json"])
    assert stix["type"] == "bundle"
    assert stix["objects"][0]["pattern"] == "[ipv4-addr:value = '198.51.100.22']"


def test_overview_provenance_filter_and_banner(qapp, memory_db, monkeypatch):
    ds = Dataset(id="ds-real-1", name="CICIDS-2017-Production", filename="a.csv", file_path="/tmp/a.csv")
    memory_db.add(ds)
    a_real = Alert(
        id="alert-real-1",
        timestamp=datetime.now(timezone.utc),
        src_ip="10.0.0.5",
        src_port=1234,
        dst_ip="198.51.100.22",
        dst_port=443,
        protocol="TCP",
        attack_category="C2 Beaconing",
        severity="critical",
        confidence=0.95,
        status="open",
        source_dataset_id="ds-real-1",
        source_row_index=42,
    )
    a_synth = Alert(
        id="alert-synth-1",
        timestamp=datetime.now(timezone.utc),
        src_ip="10.0.0.9",
        src_port=2222,
        dst_ip="192.168.1.50",
        dst_port=80,
        protocol="TCP",
        attack_category="PortScan",
        severity="medium",
        confidence=0.75,
        status="open",
        source_dataset_id="cicids-2017-sample",
    )
    memory_db.add_all([a_real, a_synth])
    memory_db.commit()

    monkeypatch.setattr("desktop.views.overview_view.SessionLocal", lambda: memory_db)
    view = OverviewView()
    assert view.event_list.count() == 2

    view.combo_source.setCurrentText("Dataset only")
    assert view.event_list.count() == 1
    view.event_list.setCurrentRow(0)
    assert "CICIDS-2017-Production" in view.lbl_provenance_banner.text()
    assert "Row #42" in view.lbl_provenance_banner.text()

    view.combo_source.setCurrentText("Synthetic only")
    assert view.event_list.count() == 1
    view.event_list.setCurrentRow(0)
    assert "SYNTHETIC / DEMO" in view.lbl_provenance_banner.text()

    view.deleteLater()
    qapp.processEvents()


def test_investigation_red_blue_debate_and_override_hypothesis(qapp, memory_db, monkeypatch):
    from unittest.mock import patch
    from app.models.entities import EvidenceLedgerEntry, HypothesisRecord, Investigation
    from desktop.views.investigation_view import InvestigationView

    alert = Alert(
        id="alert-inv-1",
        timestamp=datetime.now(timezone.utc),
        src_ip="172.16.0.1",
        src_port=12345,
        dst_ip="192.168.10.50",
        dst_port=80,
        protocol="TCP",
        attack_category="DDoS Volumetric Surge",
        severity="critical",
        confidence=0.96,
        status="open",
    )
    inv = Investigation(id="inv-1", alert_id=alert.id, status="completed")
    evd = EvidenceLedgerEntry(
        id="evd-1",
        investigation_id=inv.id,
        evidence_uid="EVD-001",
        event_id=alert.id,
        source_type="traffic_flow",
        observed_fact="Observed volumetric flow",
        provenance="Local SQLite",
        content_hash="0" * 64,
    )
    hyp = HypothesisRecord(
        id="hyp-1",
        investigation_id=inv.id,
        hypothesis_uid="HYP-001",
        category="malicious",
        statement="Malicious DDoS surge",
        rationale="Initial automated rationale",
        status="UNRESOLVED",
    )
    memory_db.add_all([alert, inv, evd, hyp])
    memory_db.commit()

    monkeypatch.setattr("desktop.views.investigation_view.SessionLocal", lambda: memory_db)
    view = InvestigationView()
    view.selected_inv_id = inv.id

    with patch("PySide6.QtWidgets.QMessageBox.information") as mock_info:
        view._run_red_blue_debate()
        assert mock_info.called
        title, body = mock_info.call_args[0][1], mock_info.call_args[0][2]
        assert "Red/Blue" in title
        assert "Adjudicated Winner" in body

    with (
        patch("PySide6.QtWidgets.QInputDialog.getItem", side_effect=[
            ("MALICIOUS — Malicious DDoS surge (UNRESOLVED)", True),
            ("SUPPORTED", True),
        ]),
        patch("PySide6.QtWidgets.QInputDialog.getText", return_value=("Confirmed by PCAP", True)),
        patch("PySide6.QtWidgets.QMessageBox.information") as mock_info,
    ):
        view._override_hypothesis()
        assert mock_info.called
        updated_hyp = memory_db.query(HypothesisRecord).filter_by(id="hyp-1").one()
        assert updated_hyp.status == "SUPPORTED"
        assert "[ANALYST OVERRIDE] Confirmed by PCAP" in updated_hyp.rationale

    view.deleteLater()
    qapp.processEvents()


def test_live_telemetry_tailer_scores_with_trained_model(memory_db):
    import joblib
    from sklearn.linear_model import LogisticRegression
    from app.models.entities import ModelVersion

    with tempfile.TemporaryDirectory() as tmp:
        X = [[0.0, 0.0], [0.1, 0.1], [10.0, 10.0], [12.0, 11.0]]
        y = [0, 0, 1, 1]
        clf = LogisticRegression().fit(X, y)
        bundle_path = os.path.join(tmp, "rf_test.joblib")
        joblib.dump(
            {
                "model": clf,
                "preprocessor": {},
                "features": ["Flow Duration", "Total Fwd Packets"],
                "classes": ["BENIGN", "DDoS"],
            },
            bundle_path,
        )

        ds = Dataset(id="ds-ml-1", name="ML-DS", filename="ml.csv", file_path="/tmp/ml.csv")
        mv = ModelVersion(
            id="mv-1",
            name="Test LogReg",
            algorithm="logistic_regression",
            dataset_id=ds.id,
            target_column="Label",
            artifact_path=bundle_path,
            status="ready",
        )
        memory_db.add_all([ds, mv])
        memory_db.commit()

        log_path = os.path.join(tmp, "ml_stream.jsonl")
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "src_ip": "10.0.0.10",
                "dest_ip": "198.51.100.22",
                "dest_port": 443,
                "proto": "TCP",
                "Flow Duration": 11.5,
                "Total Fwd Packets": 11.0,
            }) + "\n")

        tailer = LiveTelemetryTailer(log_path, start_at_end=False)
        assert tailer.poll_and_ingest(memory_db) == 1
        assert len(tailer.last_ingested_alerts) == 1
        alert = memory_db.query(Alert).filter_by(id=tailer.last_ingested_alerts[0]["id"]).one()
        assert alert.attack_category == "DDoS"
        assert alert.severity == "critical"
        raw = json.loads(alert.raw_features_json)
        assert raw["ml_inference"]["model_id"] == "mv-1"
        assert raw["ml_inference"]["predicted_label"] == "DDoS"


def test_overview_auto_investigate_and_batch_enrich_toast(qapp, memory_db, monkeypatch):
    monkeypatch.setattr("desktop.views.overview_view.SessionLocal", lambda: memory_db)
    alert = Alert(
        id="alert-crit-1",
        timestamp=datetime.now(timezone.utc),
        src_ip="10.0.0.2",
        src_port=5000,
        dst_ip="198.51.100.22",
        dst_port=443,
        protocol="TCP",
        attack_category="C2 Beaconing",
        severity="critical",
        confidence=0.97,
        status="open",
        source_dataset_id="live_stream:eve.jsonl",
    )
    memory_db.add(alert)
    memory_db.commit()

    view = OverviewView()
    view.chk_auto_investigate.setChecked(True)
    emitted = []
    view.investigate_event.connect(emitted.append)

    view._on_batch_enrich_finished({
        "total": 1,
        "results": {"198.51.100.22": "🚨 98%"},
        "flagged": ["198.51.100.22 (98% AbuseIPDB)"],
        "high_crit_ips": {"198.51.100.22"},
    })
    assert emitted == ["alert-crit-1"]
    assert view._ioc_cache["198.51.100.22"] == "🚨 98%"
    assert "198.51.100.22" in view.lbl_ops_status.text()

    view.deleteLater()
    qapp.processEvents()
