import json
import pytest

from app.models.entities import Alert, ModelVersion, ModelEvaluation, Dataset, Investigation
from desktop.services.evaluation_service import EvaluationService


def test_detection_evaluation_report(db_session):
    """
    Test 1: Verification of leak-free detection evaluation reporting.
    """
    ds = Dataset(
        name="CICIDS2017 Synthetic Sample",
        filename="sample_cicids2017.csv",
        file_path="data/samples/sample_cicids2017.csv",
        row_count=500,
        target_column="Label",
        label_distribution_json=json.dumps({"BENIGN": 450, "DDoS": 50}),
    )
    db_session.add(ds)
    db_session.flush()

    mv = ModelVersion(
        name="Random Forest Baseline",
        algorithm="random_forest",
        dataset_id=ds.id,
        target_column="Label",
        feature_columns_json=json.dumps(["Flow Duration", "Flow Bytes/s"]),
    )
    db_session.add(mv)
    db_session.flush()

    me = ModelEvaluation(
        model_id=mv.id,
        accuracy=0.96,
        precision_macro=0.94,
        recall_macro=0.95,
        f1_macro=0.945,
        false_positive_rate=0.02,
        confusion_matrix_json=json.dumps([[90, 2], [2, 6]]),
        classification_report_json=json.dumps({
            "BENIGN": {"precision": 0.97, "recall": 0.98, "f1-score": 0.975, "support": 92},
            "DDoS": {"precision": 0.75, "recall": 0.75, "f1-score": 0.75, "support": 8},
        }),
    )
    db_session.add(me)
    db_session.commit()

    report = EvaluationService.get_detection_evaluation_report(model_id=mv.id, db=db_session)
    assert report["has_model"] is True
    assert report["algorithm"] == "RANDOM_FOREST"
    assert report["random_seed"] == 42
    assert "80% Train / 20% Held-Out Test" in report["train_test_split"]
    assert report["metrics"]["accuracy"] == 0.96
    assert report["metrics"]["f1_macro"] == 0.945

    # Check warnings for synthetic and small dataset
    warns = report["warnings"]
    assert any("synthetic" in w.lower() for w in warns)
    assert any("small sample" in w.lower() for w in warns)


def test_controlled_ablation_experiments(db_session):
    """
    Test 2: Verification of controlled multi-agent ablation variants.
    """
    # Create 2 test alerts
    for i in range(2):
        alt = Alert(
            src_ip=f"192.168.1.{10+i}",
            dst_ip="10.0.0.1",
            src_port=40000 + i,
            dst_port=80,
            protocol="TCP",
            attack_category="PortScan",
            severity="medium",
            confidence=0.89,
            raw_features_json=json.dumps({"Flow Duration": 100000 + i*5000, "Flow Bytes/s": 35000.0}),
            status="new",
        )
        db_session.add(alt)
    db_session.commit()

    results = EvaluationService.run_controlled_ablation_experiments(sample_size=2, db=db_session)
    assert len(results) == 6

    keys = [r["variant_key"] for r in results]
    assert "full_workflow" in keys
    assert "no_questions" in keys
    assert "no_planning" in keys
    assert "traffic_only" in keys
    assert "topology_only" in keys
    assert "no_review" in keys

    for r in results:
        assert r["sample_count"] == 2
        assert r["mean_latency_ms"] > 0
        assert 0.0 <= r["resolution_rate_pct"] <= 100.0


def test_record_expert_review(db_session):
    """
    Test 3: Verification of human expert rubric recording and verdict sign-off.
    """
    alert = Alert(
        src_ip="192.168.1.99",
        dst_ip="10.0.0.1",
        src_port=50000,
        dst_port=443,
        protocol="TCP",
        attack_category="Exploit Attempt",
        status="investigating",
    )
    db_session.add(alert)
    db_session.flush()

    inv = Investigation(
        alert_id=alert.id,
        status="verified",
        human_review_status="pending_review",
    )
    db_session.add(inv)
    db_session.commit()

    rev = EvaluationService.record_expert_review(
        investigation_id=inv.id,
        attack_type_score=5,
        entity_id_score=4,
        completeness_score=5,
        human_verdict="confirmed_incident",
        reviewer_notes="Definitive correlation with CVE-2026-1042 verified.",
        db=db_session,
    )

    assert rev is not None
    assert rev.attack_type_score == 5
    assert rev.entity_id_score == 4
    assert rev.completeness_score == 5
    assert rev.human_verdict == "confirmed_incident"

    # Verify investigation record updated
    db_session.refresh(inv)
    assert inv.human_review_status == "confirmed_incident"
    assert inv.human_reviewer_notes == "Definitive correlation with CVE-2026-1042 verified."
