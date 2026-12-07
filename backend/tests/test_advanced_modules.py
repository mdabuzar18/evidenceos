"""Unit and integration tests for EVIDENCEOS advanced detection, debate, rule, and graph modules."""

import numpy as np
from sklearn.ensemble import RandomForestClassifier

from app.detection.adversarial_tester import AdversarialRobustnessTester
from app.detection.anomaly_ensemble import ZeroDayAnomalyEnsemble
from app.detection.drift_monitor import TelemetryDriftMonitor
from app.investigation.debate import AdversarialDebateEngine
from app.investigation.graph_analytics import LateralMovementAnalyzer
from app.investigation.rule_synthesizer import DetectionRuleSynthesizer
from app.models.entities import Alert, EvidenceRecord, NetworkEntity, NetworkRelationship


def test_zero_day_anomaly_ensemble():
    rng = np.random.default_rng(42)
    X_benign = rng.normal(loc=0.0, scale=1.0, size=(60, 4))
    X_attack = rng.normal(loc=6.0, scale=1.0, size=(20, 4))

    zd = ZeroDayAnomalyEnsemble(contamination=0.05).fit(X_benign)
    X_test = np.vstack([X_benign[:20], X_attack])
    y_bin = np.array([0] * 20 + [1] * 20)

    res = zd.evaluate(X_test, y_bin)
    assert res["zero_day_detection_rate_pct"] >= 80.0
    assert res["roc_auc"] >= 0.90


def test_adversarial_robustness_tester():
    rng = np.random.default_rng(7)
    X_b = rng.normal(0.0, 0.5, size=(30, 4))
    X_m = rng.normal(5.0, 0.5, size=(30, 4))
    X = np.vstack([X_b, X_m])
    y = np.array(["BENIGN"] * 30 + ["DDoS"] * 30)

    clf = RandomForestClassifier(n_estimators=20, random_state=42).fit(X, y)
    res = AdversarialRobustnessTester.evaluate_evasion_robustness(
        clf, X_m, benign_centroid=np.mean(X_b, axis=0)
    )
    assert res["initially_detected"] == 30
    assert len(res["epsilons"]) == 4
    assert 0.0 <= res["overall_robustness_score_pct"] <= 100.0


def test_telemetry_drift_monitor():
    rng = np.random.default_rng(11)
    X_ref = rng.normal(0.0, 1.0, size=(100, 3))
    X_shifted = rng.normal(4.0, 1.0, size=(100, 3))

    res = TelemetryDriftMonitor.analyze_drift(X_ref, X_shifted, ["pkt_rate", "iat_mean", "bytes_fwd"])
    assert res["overall_status"] == "RETRAINING_RECOMMENDED"
    assert res["drifted_features_count"] == 3
    assert res["mean_psi"] >= 0.25


def test_bayesian_red_blue_debate():
    alert = Alert(
        id="evt-12345678",
        src_ip="10.0.0.5",
        dst_ip="192.168.1.50",
        dst_port=80,
        protocol="TCP",
        attack_category="DoS Hulk",
        severity="critical",
        confidence=0.95,
    )
    ev = [
        EvidenceRecord(evidence_uid="EVD-001"),
        EvidenceRecord(evidence_uid="EVD-002"),
    ]
    res = AdversarialDebateEngine.run_debate(alert, ev, rounds=3)
    assert res["rounds"] == 3
    assert res["adjudicated_winner"] == "H1_malicious"
    assert res["final_posteriors"]["H1_malicious"] > 0.7


def test_detection_rule_synthesizer():
    alert = Alert(
        id="11111111-2222-3333-4444-555555555555",
        src_ip="203.0.113.10",
        dst_ip="10.0.0.20",
        dst_port=443,
        protocol="TCP",
        attack_category="C2 Beaconing",
        severity="high",
    )
    res = DetectionRuleSynthesizer.synthesize(alert, top_features=[{"feature": "flow_iat", "shap_value": 0.42}])
    assert "title: EVIDENCEOS - C2 Beaconing" in res["sigma_yaml"]
    assert "alert tcp 203.0.113.10 any -> 10.0.0.20 443" in res["suricata_rule"]
    assert len(res["soar_playbook"]["steps"]) == 4


def test_lateral_movement_graph_analyzer():
    entities = [
        NetworkEntity(id="e1", ip_address="10.0.0.1"),
        NetworkEntity(id="e2", ip_address="10.0.0.2"),
        NetworkEntity(id="e3", ip_address="10.0.0.3"),
    ]
    rels = [
        NetworkRelationship(src_ip="10.0.0.1", dst_ip="10.0.0.2"),
        NetworkRelationship(src_ip="10.0.0.2", dst_ip="10.0.0.3"),
    ]
    res = LateralMovementAnalyzer.analyze(entities, rels)
    assert res["node_count"] == 3
    assert res["edge_count"] == 2
    assert res["patient_zero"] == "10.0.0.1"
    assert "10.0.0.2" in res["pivot_hosts"]
