from src.analyzer import risk_score, risk_level, decide_action, correlate


def test_risk_score():
    assert risk_score(8.0, 5, 10) == 110.0  # 40+50+20


def test_risk_level_boundaries():
    assert risk_level(25) == "low"
    assert risk_level(45) == "medium"
    assert risk_level(70) == "high"
    assert risk_level(95) == "critical"


def test_decide_action():
    assert decide_action("critical")["block"] is True
    assert decide_action("high")["notify"] is True
    assert decide_action("low")["block"] is False


def test_correlate():
    logs = [{"src_ip": "1.1.1.1"}, {"src_ip": "1.1.1.1"}, {"src_ip": "2.2.2.2"}]
    intel = {"1.1.1.1": {"cvss": 9.0, "malicious_count": 10}}
    res = correlate(logs, intel)
    assert res[0]["ip"] == "1.1.1.1"
    assert res[0]["event_count"] == 2
    assert res[0]["risk_level"] == "critical"
