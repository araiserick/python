from fastapi.testclient import TestClient
from src.api import app


def test_health():
    with TestClient(app) as client:
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json()["status"] == "healthy"


def test_get_logs():
    with TestClient(app) as client:
        resp = client.get("/api/v1/logs")
        assert resp.status_code == 200
        assert isinstance(resp.json(), list)


def test_get_ip():
    with TestClient(app) as client:
        resp = client.get("/api/v1/ip/1.2.3.4")
        assert resp.status_code == 200
        assert resp.json()["ip"] == "1.2.3.4"
