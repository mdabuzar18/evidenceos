import os
import json
import pytest
from app.database.session import SessionLocal, init_db
from desktop.services.dataset_service import DatasetService
from desktop.services.model_service import ModelService
from desktop.services.explainability_service import ExplainabilityService
from desktop.services.agent_service import AgentService
from desktop.services.report_service import ReportService


@pytest.fixture(scope="module")
def db_session():
    init_db()
    db = SessionLocal()
    yield db
    db.close()


def test_desktop_dataset_import_and_preview(db_session):
    ds = DatasetService.load_sample_dataset("cicids2017", db=db_session)
    assert ds is not None
    assert ds.row_count > 0
    assert ds.target_column is not None

    preview = DatasetService.get_preview_data(ds.id, limit=10, db=db_session)
    assert len(preview["columns"]) > 0
    assert len(preview["rows"]) > 0
    assert preview["target_column"] == ds.target_column


def test_desktop_model_training_and_evaluation(db_session):
    datasets = DatasetService.list_datasets(db=db_session)
    assert len(datasets) > 0
    ds = next((d for d in datasets if d.row_count >= 20 and ("cicids2017" in d.name.lower() or "synthetic" in d.name.lower())), datasets[0])

    model_ver, eval_obj = ModelService.train_model(
        dataset_id=ds.id,
        name="Pytest Random Forest Baseline",
        algorithm="random_forest",
        n_estimators=20,
        test_size=0.25,
        db=db_session
    )

    assert model_ver.id is not None
    assert model_ver.artifact_path is not None
    assert os.path.exists(model_ver.artifact_path)
    assert eval_obj.accuracy > 0.0
    assert eval_obj.f1_macro > 0.0
    assert eval_obj.test_samples_count > 0

    # Verify leak-free metadata
    report_dict = json.loads(eval_obj.classification_report_json)
    assert "_metadata" in report_dict
    meta = report_dict["_metadata"]
    assert meta["test_samples_count"] == eval_obj.test_samples_count
    assert "duplicate_leakage_count" in meta

    # Test feature importances
    imps = ModelService.get_feature_importances(model_ver.id, db=db_session)
    assert len(imps) > 0

    # Test prediction on sample row
    sample_record = {"Destination Port": 80, "Flow Duration": 250000, "Flow Bytes/s": 58000.0}
    pred_res = ModelService.predict_record(model_ver.id, sample_record, db=db_session)
    assert "prediction" in pred_res
    assert "confidence" in pred_res

    # Test Logistic Regression training as well
    model_lr, eval_lr = ModelService.train_model(
        dataset_id=ds.id,
        name="Pytest Logistic Regression Baseline",
        algorithm="logistic_regression",
        test_size=0.25,
        db=db_session
    )
    assert model_lr.id is not None
    assert eval_lr.test_samples_count > 0


def test_desktop_shap_explainability(db_session):
    models = ModelService.list_models(db=db_session)
    assert len(models) > 0
    model = models[0]

    shap_res = ExplainabilityService.compute_shap_explanations(model.id, sample_size=10, db=db_session)
    assert "global_importance" in shap_res
    assert len(shap_res["global_importance"]) > 0
    assert shap_res["model_name"] == model.name
    assert "causal_disclaimer" in shap_res


def test_desktop_agent_investigation_and_findings(db_session):
    invs = AgentService.list_investigations(db=db_session)
    assert len(invs) > 0
    inv = next((i for i in invs if any(f.finding_type == "verified_conclusion" for f in i.findings)), invs[0])

    assert len(inv.evidence_records) > 0
    assert len(inv.findings) > 0
    assert len(inv.agent_executions) > 0

    # Verify cryptographic hash presence on evidence
    for ev in inv.evidence_records:
        assert ev.content_hash.startswith("sha256-")

    # Verify finding truth categories
    types = [f.finding_type for f in inv.findings]
    assert "observed_fact" in types
    assert "model_prediction" in types
    assert "verified_conclusion" in types


def test_desktop_report_generation(db_session):
    invs = AgentService.list_investigations(db=db_session)
    assert len(invs) > 0
    inv = next((i for i in invs if any(f.finding_type == "verified_conclusion" for f in i.findings)), invs[0])

    rep = ReportService.generate_report(inv.id, analyst_name="Test Forensic Evaluator", db=db_session)
    assert rep is not None
    assert rep.pdf_path is not None
    assert rep.json_path is not None
    assert os.path.exists(rep.pdf_path)
    assert os.path.exists(rep.json_path)

    # Check JSON validity and required scientific metadata
    with open(rep.json_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    assert data["case_id"] is not None
    assert len(data["evidence_register"]) > 0
    assert len(data["agent_findings"]) > 0
    assert "model_version" in data
    assert "dataset_source" in data
    assert "verification_audit" in data
