def risk_score(cvss: float, malicious_count: int, event_count: int) -> float:
    # Формула: CVSS * 5 + детекты * 10 + частота в логах * 2
    return round(cvss * 5 + malicious_count * 10 + event_count * 2, 1)

def risk_level(score: float) -> str:
    if score >= 80: return "critical"
    if score >= 60: return "high"
    if score >= 30: return "medium"
    return "low"

def decide_action(level: str) -> dict:
    if level == "critical": return {"block": True, "notify": True, "log": True}
    if level == "high": return {"block": False, "notify": True, "log": True}
    return {"block": False, "notify": False, "log": True}

def correlate(logs: list[dict], intel: dict) -> list[dict]:
    from collections import Counter
    counts = Counter(x["src_ip"] for x in logs)
    out = []
    for ip, n in counts.items():
        info = intel.get(ip, {})
        cvss = float(info.get("cvss", 0.0))
        mal = int(info.get("malicious_count", 0))
        sc = risk_score(cvss, mal, n)
        lv = risk_level(sc)
        out.append({"ip": ip, "event_count": n, "cvss": cvss, "malicious_count": mal,
                    "risk_score": sc, "risk_level": lv, "action": decide_action(lv)})
    return sorted(out, key=lambda t: t["risk_score"], reverse=True)
