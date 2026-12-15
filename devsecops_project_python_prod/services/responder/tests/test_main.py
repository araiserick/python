from fastapi.testclient import TestClient

from src.main import act, app


def test_health():
    with TestClient(app) as c:
        assert c.get("/health").status_code == 200


def test_act_block():
    t = {"ip": "1.1.1.1", "risk_level": "critical", "risk_score": 90,
         "action": {"block": True, "notify": True, "log": True}}
    assert act(t)["block"] is True


def test_act_log_only():
    t = {"ip": "2.2.2.2", "risk_level": "low", "risk_score": 5,
         "action": {"block": False, "notify": False, "log": True}}
    assert act(t)["block"] is False
