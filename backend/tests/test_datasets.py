import io
import os
import pytest


def test_load_sample_cicids2017(client):
    res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017"})
    assert res.status_code == 201
    data = res.json()
    assert data["name"] == "CICIDS2017 Synthetic Benchmark (Flows)"
    assert data["row_count"] > 0
    assert data["column_count"] > 10
    assert "Label" in data["columns"]
    assert data["target_column"] == "Label"
    assert "BENIGN" in data["label_distribution"]
    assert data["status"] == "ready"


def test_load_sample_unsw_nb15(client):
    res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "unsw_nb15"})
    assert res.status_code == 201
    data = res.json()
    assert "UNSW-NB15" in data["name"]
    assert data["row_count"] > 0
    assert "proto" in data["columns"]
    assert data["target_column"] in ["label", "attack_cat"]


def test_load_invalid_sample_type(client):
    res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "non_existent_dataset"})
    assert res.status_code == 400
    assert "Unknown sample type" in res.json()["detail"]


def test_list_datasets(client):
    client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017"})
    res = client.get("/api/v1/datasets")
    assert res.status_code == 200
    datasets = res.json()
    assert isinstance(datasets, list)
    assert len(datasets) >= 1


def test_get_dataset_and_preview(client):
    load_res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017"})
    ds_id = load_res.json()["id"]

    # Get details
    detail_res = client.get(f"/api/v1/datasets/{ds_id}")
    assert detail_res.status_code == 200
    assert detail_res.json()["id"] == ds_id

    # Get preview
    prev_res = client.get(f"/api/v1/datasets/{ds_id}/preview?limit=10")
    assert prev_res.status_code == 200
    prev_data = prev_res.json()
    assert prev_data["dataset_id"] == ds_id
    assert len(prev_data["preview_rows"]) <= 10
    assert len(prev_data["columns"]) > 0


def test_update_target_column(client):
    load_res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017"})
    ds = load_res.json()
    ds_id = ds["id"]
    new_target = ds["columns"][0]

    update_res = client.put(f"/api/v1/datasets/{ds_id}/target", json={"target_column": new_target})
    assert update_res.status_code == 200
    assert update_res.json()["target_column"] == new_target


def test_update_target_column_invalid(client):
    load_res = client.post("/api/v1/datasets/load-sample", json={"sample_type": "cicids2017"})
    ds_id = load_res.json()["id"]

    update_res = client.put(f"/api/v1/datasets/{ds_id}/target", json={"target_column": "non_existent_column_xyz"})
    assert update_res.status_code == 400


def test_upload_valid_csv(client):
    csv_content = (
        "src_ip,dst_ip,protocol,flow_duration,label\n"
        "192.168.1.10,10.0.0.1,TCP,150,BENIGN\n"
        "192.168.1.11,10.0.0.1,TCP,250,BENIGN\n"
        "192.168.1.12,10.0.0.1,UDP,50,ATTACK\n"
    )
    files = {"file": ("test_flow.csv", io.BytesIO(csv_content.encode("utf-8")), "text/csv")}
    data = {"dataset_name": "Test Flow Upload"}

    res = client.post("/api/v1/datasets/upload", files=files, data=data)
    assert res.status_code == 201
    uploaded = res.json()
    assert uploaded["name"] == "Test Flow Upload"
    assert uploaded["row_count"] == 3
    assert uploaded["column_count"] == 5
    assert uploaded["target_column"] == "label"
    assert uploaded["label_distribution"]["BENIGN"] == 2
    assert uploaded["label_distribution"]["ATTACK"] == 1

    # Clean up test dataset
    del_res = client.delete(f"/api/v1/datasets/{uploaded['id']}")
    assert del_res.status_code == 200
    assert del_res.json()["success"] is True


def test_upload_empty_csv(client):
    files = {"file": ("empty.csv", io.BytesIO(b""), "text/csv")}
    res = client.post("/api/v1/datasets/upload", files=files)
    assert res.status_code == 400
    assert "empty" in res.json()["detail"].lower()


def test_upload_non_csv(client):
    files = {"file": ("malicious.exe", io.BytesIO(b"fake binary content"), "application/octet-stream")}
    res = client.post("/api/v1/datasets/upload", files=files)
    assert res.status_code == 400
    assert "only csv" in res.json()["detail"].lower()
