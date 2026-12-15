from src.scoring import correlate, risk_level, risk_score


def test_risk_score():
    assert risk_score(8.0, 5, 10) == 110.0


def test_risk_level():
    assert risk_level(95) == "critical"
    assert risk_level(20) == "low"


def test_correlate():
    logs = [{"src_ip": "1.1.1.1"}, {"src_ip": "1.1.1.1"}]
    res = correlate(logs, {"1.1.1.1": {"cvss": 9.0, "malicious_count": 10}})
    assert res[0]["event_count"] == 2
    assert res[0]["risk_level"] == "critical"
