import pytest


def test_list_and_seed_alerts(client):
    res = client.get("/api/v1/alerts")
    assert res.status_code == 200
    alerts = res.json()
    assert isinstance(alerts, list)
    assert len(alerts) >= 1
    first = alerts[0]
    assert "src_ip" in first
    assert "dst_ip" in first
    assert "severity" in first
    assert "attack_category" in first


def test_get_alert_by_id(client):
    list_res = client.get("/api/v1/alerts")
    alert_id = list_res.json()[0]["id"]

    res = client.get(f"/api/v1/alerts/{alert_id}")
    assert res.status_code == 200
    assert res.json()["id"] == alert_id


def test_filter_alerts_by_severity(client):
    res = client.get("/api/v1/alerts?severity=high")
    assert res.status_code == 200
    for a in res.json():
        assert a["severity"] == "high"


def test_list_and_seed_investigations(client):
    res = client.get("/api/v1/investigations")
    assert res.status_code == 200
    invs = res.json()
    assert isinstance(invs, list)
    assert len(invs) >= 1
    first = invs[0]
    assert "evidence_records" in first
    assert "findings" in first
    assert "agent_executions" in first
    assert len(first["evidence_records"]) >= 1
    assert len(first["findings"]) >= 1


def test_close_investigation(client):
    list_res = client.get("/api/v1/investigations")
    inv_id = list_res.json()[0]["id"]

    res = client.post(f"/api/v1/investigations/{inv_id}/close")
    assert res.status_code == 200
    assert res.json()["status"] == "closed"
    assert res.json()["closed_at"] is not None
