from src.scoring import risk_score, risk_level, correlate

def test_risk_score_calculation():
    assert risk_score(8.0, 5, 10) == 110.0

def test_risk_level_boundaries():
    assert risk_level(85) == "critical"
    assert risk_level(65) == "high"
    assert risk_level(35) == "medium"
    assert risk_level(10) == "low"

def test_correlate_logic():
    logs = [{"src_ip": "1.1.1.1"}, {"src_ip": "1.1.1.1"}]
    intel = {"1.1.1.1": {"cvss": 9.0, "malicious_count": 10}}
    res = correlate(logs, intel)
    assert res[0]["event_count"] == 2
    assert res[0]["risk_level"] == "critical"
