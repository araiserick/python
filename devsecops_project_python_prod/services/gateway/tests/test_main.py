from fastapi.testclient import TestClient

from src.main import app


def test_health():
    with TestClient(app) as c:
        assert c.get("/health").status_code == 200


def test_login_bad():
    with TestClient(app) as c:
        r = c.post("/auth/login", json={"username": "x", "password": "y"})
        assert r.status_code == 401


def test_login_ok():
    with TestClient(app) as c:
        r = c.post("/auth/login", json={"username": "admin", "password": "admin-demo"})
        assert r.status_code == 200
        assert "access_token" in r.json()
