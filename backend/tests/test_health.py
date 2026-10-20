def test_root_endpoint(client):
    response = client.get("/")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "operational"
    assert "version" in data
    assert data["docs"] == "/docs"


def test_health_endpoint(client):
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["database"]["status"] == "healthy"
    assert data["storage"]["status"] == "healthy"
    assert data["ai_service"]["status"] == "operational"
    assert "stats" in data
    assert "datasets" in data["stats"]
    assert "models" in data["stats"]
    assert "alerts" in data["stats"]
    assert "investigations" in data["stats"]
