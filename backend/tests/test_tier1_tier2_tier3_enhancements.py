import json
import os
import pytest
from unittest.mock import patch
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication

from app.investigation.stix import generate_stix21_bundle, MITRE_ATTACK_MAP
from app.investigation.agents import AdversarialDebateAgent
from app.investigation.models import (
    InvestigationEvent, HypothesisModel, EvidenceItemModel
)
from app.investigation.counterfactual import CounterfactualExplainer
from app.datasets.zeek import ZeekLogParser, ZeekObservation
from app.investigation.local_llm import LocalLLMQuestionRefiner
from app.investigation.campaign import CampaignCorrelator
from app.investigation.crypto_seal import Ed25519CustodySigner
from desktop.views.reports_view import ReportsView
from app.models.entities import Alert, Investigation, IncidentReport


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app


def test_stix21_bundle_generation():
    report_data = {
        "case_id": "CASE-1234ABCD",
        "title": "Forensic Incident Investigation Dossier — CASE-1234ABCD",
        "summary": "High volume DDoS LOIC flood targeting web server",
        "generated_at": "2026-11-04T12:00:00.000Z",
        "analyst": "SOC Tier 3 Examiner",
        "severity": "critical",
        "provenance_type": "benchmark_synthetic",
        "alert": {
            "src_ip": "192.168.1.100",
            "dst_ip": "10.0.0.5",
            "src_port": 44550,
            "dst_port": 80,
            "protocol": "TCP",
            "attack_category": "DDoS-LOIC-HTTP",
        },
    }
    bundle = generate_stix21_bundle(report_data)
    assert bundle["type"] == "bundle"
    assert bundle["id"].startswith("bundle--")
    assert len(bundle["objects"]) >= 5

    types = [obj["type"] for obj in bundle["objects"]]
    assert "identity" in types
    assert "attack-pattern" in types
    assert "indicator" in types
    assert "observed-data" in types
    assert "sighting" in types
    assert "report" in types

    atk = next(obj for obj in bundle["objects"] if obj["type"] == "attack-pattern")
    assert atk["external_references"][0]["external_id"] == "T1499"


def test_adversarial_debate_agent():
    event = InvestigationEvent(
        event_id="EVT-TEST",
        src_ip="192.168.10.15",
        dst_ip="172.16.0.1",
        src_port=55120,
        dst_port=80,
        protocol="TCP",
        timestamp="2026-11-04T12:00:00Z",
        model_prediction="DDoS",
        raw_features={"Flow Duration": 1500, "Flow Bytes/s": 85000, "Total Fwd Packets": 450, "Total Backward Packets": 0, "SYN Flag Count": 2},
    )

    hypotheses = [
        HypothesisModel(
            hypothesis_uid="H1",
            category="malicious",
            statement="Volumetric HTTP assault",
            rationale="Flow rate is anomalous",
            status="SUPPORTED",
        ),
        HypothesisModel(
            hypothesis_uid="H2",
            category="benign",
            statement="Legitimate backup transfer",
            rationale="Host is in subnet",
            status="UNRESOLVED",
        ),
    ]

    evidence = [
        EvidenceItemModel(
            evidence_uid="EVD-001",
            event_id="EVT-TEST",
            source_type="traffic_flow",
            observed_fact="High packet rate",
            timestamp="2026-11-04T12:00:00Z",
            relation_type="supporting",
        )
    ]

    agent = AdversarialDebateAgent()
    debate = agent.debate_and_stress_test(hypotheses, evidence, event)

    assert debate.leading_hypothesis_uid == "H1"
    assert debate.leading_category == "malicious"
    assert "Confirmation Bias Alert" in debate.adversarial_critique
    assert len(debate.counter_explanations) >= 1
    assert len(debate.falsification_tests) >= 1
    assert 0.0 <= debate.residual_doubt_score <= 1.0


def test_counterfactual_explainer():
    features = ["Flow Duration", "Total Fwd Packets", "Flow Bytes/s", "SYN Flag Count"]
    vector = [1200.0, 450.0, 95000.0, 4.0]

    class MockModel:
        def predict(self, X):
            # Returns Attack if Bytes/s > 20000 or SYN > 1, else BENIGN
            if X[0][2] > 20000 or X[0][3] > 1:
                return ["DDoS"]
            return ["BENIGN"]

    res = CounterfactualExplainer.generate_counterfactual(
        model=MockModel(),
        feature_names=features,
        flow_vector=vector,
        target_class="BENIGN",
    )

    assert res["original_prediction"] == "DDoS"
    assert not res["is_already_target"]
    assert len(res["perturbations"]) >= 1
    assert res["distance_metric"] > 0
    assert "sensitive" in res["forensic_insight"]


def test_zeek_log_parser(tmp_path):
    log_content = (
        "#separator \\x09\n"
        "#set_separator ,\n"
        "#empty_field (empty)\n"
        "#unset_field -\n"
        "#fields ts id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state\n"
        "#types time addr port addr port string string interval count count string\n"
        "1500000000.123456\t192.168.1.50\t49152\t10.0.0.1\t80\ttcp\thttp\t0.045\t450\t1200\tSF\n"
        "1500000001.234567\t192.168.1.51\t49153\t10.0.0.1\t443\ttcp\tssl\t-\t-\t-\tS0\n"
    )
    conn_log = tmp_path / "conn.log"
    conn_log.write_text(log_content, encoding="utf-8")

    manifest, observations = ZeekLogParser.parse_file(str(conn_log))
    assert manifest["log_type"] == "conn"
    assert manifest["total_records"] == 2
    assert len(observations) == 2

    obs1 = observations[0]
    assert obs1.src_ip == "192.168.1.50"
    assert obs1.dst_ip == "10.0.0.1"
    assert obs1.dst_port == 80
    assert obs1.protocol == "TCP"
    assert obs1.attributes["conn_state"] == "SF"
    assert obs1.attributes["orig_bytes"] == "450"

    obs2 = observations[1]
    assert obs2.attributes["duration"] is None  # Unset field '-' parsed as None


def test_local_llm_question_refiner_fallback():
    # Tests offline resilience when local endpoint is unreachable
    refiner = LocalLLMQuestionRefiner(base_url="http://127.0.0.1:54321/v1", model="llama3.2", timeout=0.2)
    event = InvestigationEvent(
        event_id="EVT-TEST", src_ip="1.1.1.1", dst_ip="2.2.2.2",
        src_port=1234, dst_port=80, protocol="TCP", timestamp="now",
    )
    questions = []
    res_q, telemetry = refiner.refine(event, questions)
    assert telemetry["provider"] == "local_llm"
    assert telemetry["state"] == "no_questions"


def test_campaign_correlator():
    class MockAlert:
        def __init__(self, id, dst_ip, cat, ts):
            self.id = id
            self.dst_ip = dst_ip
            self.src_ip = "192.168.1.99"
            self.attack_category = cat
            self.timestamp = ts

    alerts = [
        MockAlert("A1", "10.0.0.5", "PortScan", "2026-11-04 10:00:00"),
        MockAlert("A2", "10.0.0.5", "SSH-Patator", "2026-11-04 10:15:00"),
        MockAlert("A3", "10.0.0.5", "DDoS-LOIC", "2026-11-04 10:30:00"),
    ]

    campaigns = CampaignCorrelator.correlate_alerts(alerts)
    assert len(campaigns) == 1
    cmp = campaigns[0]
    assert cmp["target_host"] == "10.0.0.5"
    assert cmp["is_multi_stage"]
    assert cmp["assessed_severity"] == "critical"
    stages = [s["stage"] for s in cmp["mitre_kill_chain"]]
    assert "discovery" in stages
    assert "credential-access" in stages
    assert "impact" in stages


def test_ed25519_custody_signer():
    data = {"case_id": "CASE-TEST", "verdict": "VERIFIED", "timestamp": "2026-11-04T12:00:00Z"}
    seal = Ed25519CustodySigner.sign_dossier(data)

    assert seal["signature_algorithm"] == "Ed25519"
    assert "public_key_b64" in seal
    assert "signature_b64" in seal

    valid = Ed25519CustodySigner.verify_dossier(
        data, seal["signature_b64"], seal["public_key_b64"]
    )
    assert valid

    # Tamper check: modifying data must fail verification
    tampered = dict(data)
    tampered["verdict"] = "TAMPERED"
    invalid = Ed25519CustodySigner.verify_dossier(
        tampered, seal["signature_b64"], seal["public_key_b64"]
    )
    assert not invalid


def test_reports_view_extended_features(qapp, db_session, monkeypatch, tmp_path):
    monkeypatch.setattr("desktop.views.reports_view.SessionLocal", lambda: db_session)

    alert = Alert(
        src_ip="192.168.1.10", dst_ip="10.0.0.1", dst_port=80,
        attack_category="DDoS", confidence=0.95,
    )
    db_session.add(alert)
    db_session.flush()

    inv = Investigation(alert_id=alert.id, status="verified", severity="high")
    db_session.add(inv)
    db_session.flush()

    js = tmp_path / "rep.json"
    js.write_text(json.dumps({
        "case_id": f"CASE-{inv.id[:8].upper()}",
        "analyst": "SOC Examiner",
        "generated_at": "2026-11-04T12:00:00Z",
        "alert": {"src_ip": "192.168.1.10", "dst_ip": "10.0.0.1", "dst_port": 80, "protocol": "TCP", "attack_category": "DDoS", "confidence": 0.95},
        "hypotheses_evaluation": [
            {"hypothesis_uid": "H1", "statement": "DDoS flood", "status": "SUPPORTED", "prior_probability": 0.33, "posterior_probability": 0.92}
        ],
    }), encoding="utf-8")

    rep = IncidentReport(
        investigation_id=inv.id, title="Test Case Report", summary="DDoS summary",
        severity="high", status="generated", json_path=str(js),
    )
    db_session.add(rep)
    db_session.flush()

    view = ReportsView()
    view._select_report(rep.id)

    # 1. Test Theme Switching
    view.combo_theme.setCurrentText("Courtroom White")
    assert view.current_theme == "white"
    view.combo_theme.setCurrentText("Workstation Dark")
    assert view.current_theme == "dark"

    # 2. Test Delta Toggle
    view.btn_toggle_delta.click()
    assert view.show_delta
    assert "⚡ Multi-Round Investigation Delta" in view.doc_viewer.toPlainText()

    # 3. Test Deep Link anchor clicking
    with patch("desktop.views.reports_view.QMessageBox.information") as mock_info, \
         patch.object(view, "navigate_to_domain") as mock_dom:
        view._on_anchor_clicked(QUrl("evidenceos://domain/malicious-target.com"))
        mock_dom.emit.assert_called_with("malicious-target.com")

        view._on_anchor_clicked(QUrl("evidenceos://evidence/EVD-001"))
        assert mock_info.called

    # 4. Test STIX 2.1 Export
    stix_out = str(tmp_path / "out.stix2.json")
    with patch("desktop.views.reports_view.QFileDialog.getSaveFileName", return_value=(stix_out, "")), \
         patch("desktop.views.reports_view.QMessageBox.information"):
        view._export_current_stix()
    assert os.path.isfile(stix_out)
    with open(stix_out, "r", encoding="utf-8") as f:
        data = json.load(f)
        assert data["type"] == "bundle"

    view.deleteLater()
    qapp.processEvents()
