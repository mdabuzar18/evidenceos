"""Comprehensive tests for genuine CICIDS2017 dataset integration,
schema validation, leak-free ML pipeline, stratified sampling, and provenance integrity.
"""
import os
import json
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.models.entities import Dataset, ModelVersion, ModelEvaluation
from app.datasets.cicids2017 import (
    CICIDS2017_CANONICAL_COLUMNS,
    validate_cicids2017_schema,
    analyze_cicids2017_dataset,
    perform_stratified_sampling,
    import_cicids2017_csv,
    compute_file_sha256,
)
from desktop.services.dataset_service import DatasetService
from desktop.services.model_service import ModelService
from desktop.services.evaluation_service import EvaluationService


@pytest.fixture
def genuine_research_csv():
    """Path to the authentic CICIDS2017 research sample."""
    path = os.path.join(settings.SAMPLES_DIR, "cicids2017_research_sample.csv")
    assert os.path.exists(path), f"Sample file not found at {path}"
    return path


def test_cicids2017_schema_validation_and_column_matching(genuine_research_csv):
    """Test 1: Genuine CICIDS2017 schema validation detects all 79 columns and matches UNB standard."""
    valid, err, meta = validate_cicids2017_schema(genuine_research_csv)
    assert valid is True
    assert err is None
    assert meta["matched_column_count"] == 79
    assert meta["canonical_total_count"] == 79
    assert meta["match_ratio"] == 1.0
    assert meta["target_column"] == "Label"
    assert "clean_to_raw_map" in meta
    # Ensure leading spaces in raw columns are mapped to clean columns
    assert "Destination Port" in meta["clean_columns"]
    assert "Flow Duration" in meta["clean_columns"]
    assert "Label" in meta["clean_columns"]


def test_cicids2017_incompatible_schema_rejection(tmp_path):
    """Test 2: Schema validator rejects incompatible non-CICIDS CSV files (e.g. UNSW-NB15 or random CSVs)."""
    random_csv = tmp_path / "incompatible.csv"
    random_csv.write_text("id,dur,proto,service,state,spkts,dpkts,sbytes,dbytes,rate,sttl,attack_cat,label\n1,0.1,tcp,http,FIN,10,8,400,800,100,64,Normal,0\n")
    
    valid, err, meta = validate_cicids2017_schema(str(random_csv))
    assert valid is False
    assert err is not None
    assert "CICIDS2017" in err or "Label" in err


def test_cicids2017_detects_infinities_and_nans(genuine_research_csv):
    """Test 3: Detects infinity and missing values without crashing (common in Flow Bytes/s)."""
    stats = analyze_cicids2017_dataset(genuine_research_csv)
    assert stats["row_count"] == 1050
    assert stats["column_count"] == 79
    assert "Flow Bytes/s" in stats["infinity_counts"]
    # Check that known infinities injected in the research sample are detected
    assert stats["infinity_counts"]["Flow Bytes/s"] >= 1
    assert stats["missing_values"]["Flow Bytes/s"] >= 1


def test_cicids2017_genuine_class_distribution(genuine_research_csv):
    """Test 4: Reports exact class counts for genuine attack labels."""
    stats = analyze_cicids2017_dataset(genuine_research_csv)
    dist = stats["label_distribution"]
    assert "BENIGN" in dist
    assert "DoS Hulk" in dist
    assert "PortScan" in dist
    assert "DDoS" in dist
    assert dist["BENIGN"] == 600
    assert dist["DoS Hulk"] == 200
    assert dist["PortScan"] == 150
    assert dist["DDoS"] == 100


def test_reproducible_stratified_sampling(genuine_research_csv):
    """Test 5: Stratified sampling preserves exact class proportions and is deterministic."""
    df = pd.read_csv(genuine_research_csv)
    df.columns = [c.strip() for c in df.columns]

    # Sample 300 rows using random_state=42
    sample_1 = perform_stratified_sampling(df, "Label", target_sample_size=300, random_state=42)
    sample_2 = perform_stratified_sampling(df, "Label", target_sample_size=300, random_state=42)

    # Determinism
    pd.testing.assert_frame_equal(sample_1, sample_2)

    # Class proportion preservation
    orig_dist = df["Label"].value_counts(normalize=True).to_dict()
    samp_dist = sample_1["Label"].value_counts(normalize=True).to_dict()

    for cls in orig_dist:
        assert cls in samp_dist
        # Difference in proportion should be less than 2%
        assert abs(orig_dist[cls] - samp_dist[cls]) < 0.02


def test_stratified_sampling_protects_minority_attack_classes(tmp_path):
    """Test 6: Rare minority attack classes (e.g. Heartbleed with 2 records) are never dropped."""
    records = []
    for _ in range(990):
        records.append({"feat1": 1.0, "Label": "BENIGN"})
    for _ in range(8):
        records.append({"feat1": 2.0, "Label": "Bot"})
    for _ in range(2):
        records.append({"feat1": 3.0, "Label": "Heartbleed"})

    df = pd.DataFrame(records)
    sampled = perform_stratified_sampling(df, "Label", target_sample_size=100, random_state=42)

    assert "Heartbleed" in sampled["Label"].values
    assert "Bot" in sampled["Label"].values
    assert "BENIGN" in sampled["Label"].values
    assert len(sampled) <= 105


def test_sha256_hash_preservation_and_provenance(genuine_research_csv, db_session):
    """Test 7: SHA-256 hash is computed and stored along with rich provenance metadata."""
    expected_sha256 = compute_file_sha256(genuine_research_csv)

    dataset = import_cicids2017_csv(
        file_path=genuine_research_csv,
        display_name="CICIDS2017 Test Capture",
        stratified_sample_size=500,
        random_state=42,
        db=db_session,
    )

    assert dataset.is_synthetic is False
    assert dataset.dataset_type == "cicids2017"
    assert dataset.sha256_hash == expected_sha256
    assert dataset.row_count == 500

    prov = json.loads(dataset.provenance_json)
    assert prov["original_sha256"] == expected_sha256
    assert prov["is_synthetic"] is False
    assert prov["source_url"] == "https://www.unb.ca/cic/datasets/ids-2017.html"
    assert "ingestion_timestamp" in prov
    assert prov["total_source_rows"] == 1050
    assert prov["imported_rows"] == 500


def test_synthetic_vs_real_dataset_isolation(db_session):
    """Test 8: Synthetic benchmarks are strictly labeled as is_synthetic=True and not mixed with real data."""
    # Load synthetic sample
    synth_ds = DatasetService.load_sample_dataset("cicids2017", db=db_session)
    assert synth_ds.is_synthetic is True
    assert "Synthetic" in synth_ds.name

    # Load real research sample
    real_ds = DatasetService.load_sample_dataset("cicids2017_research", db=db_session)
    assert real_ds.is_synthetic is False
    assert "Research" in real_ds.name
    assert real_ds.dataset_type == "cicids2017"

    # Distinct records and distinct physical files
    assert synth_ds.id != real_ds.id
    assert synth_ds.file_path != real_ds.file_path
    assert synth_ds.row_count != real_ds.row_count


def test_leak_free_ml_pipeline_on_cicids2017(genuine_research_csv, db_session):
    """Test 9: Trains a model on CICIDS2017 without data leakage and produces per-class metrics."""
    # Ingest genuine dataset
    ds = import_cicids2017_csv(
        file_path=genuine_research_csv,
        display_name="CICIDS2017 Research ML Model",
        stratified_sample_size=None,  # Full 1050 rows
        random_state=42,
        db=db_session,
    )

    # Train model
    model, evaluation = ModelService.train_model(
        dataset_id=ds.id,
        name="CICIDS2017 Random Forest Classifier",
        algorithm="random_forest",
        n_estimators=30,
        max_depth=8,
        test_size=0.20,
        random_state=42,
        db=db_session,
    )

    assert model.status == "ready"
    assert evaluation.accuracy > 0.85
    assert evaluation.f1_macro > 0.80
    assert evaluation.test_samples_count == 210  # 20% of 1050

    # Inspect per-class classification report
    report = json.loads(evaluation.classification_report_json)
    assert "BENIGN" in report
    assert "DoS Hulk" in report
    assert "PortScan" in report
    assert "DDoS" in report

    # Verify metadata records zero leakage and research provenance
    meta = report["_metadata"]
    assert meta["is_synthetic"] is False
    assert meta["dataset_type"] == "cicids2017"
    assert meta["duplicate_leakage_count"] == 0


def test_api_load_samples_and_import_cicids2017(client):
    """Test 10: API endpoints for loading sample datasets and importing CICIDS2017 captures."""
    # 1. Load synthetic sample
    resp = client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["is_synthetic"] is True

    # 2. Load genuine research sample
    resp_res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017_research"})
    assert resp_res.status_code == 201
    data_res = resp_res.json()
    assert data_res["is_synthetic"] is False
    assert data_res["dataset_type"] == "cicids2017"
    assert data_res["row_count"] == 1050

    # 3. Import CICIDS2017 endpoint with stratified sampling
    resp_imp = client.post(
        "/api/v1/datasets/import-cicids2017",
        json={
            "file_path": os.path.join(settings.SAMPLES_DIR, "cicids2017_research_sample.csv"),
            "display_name": "API Imported CICIDS2017",
            "stratified_sample_size": 250,
            "random_state": 42,
        },
    )
    assert resp_imp.status_code == 201
    data_imp = resp_imp.json()
    assert data_imp["row_count"] == 250
    assert data_imp["is_synthetic"] is False
    assert data_imp["dataset_type"] == "cicids2017"
