"""Корреляция данных и оценка риска (Блок А)."""
from collections import Counter


def risk_score(cvss: float, malicious_count: int, event_count: int) -> float:
    """Формула: CVSS*5 + malicious*10 + events*2 (>=2 фактора)."""
    return round(cvss * 5 + malicious_count * 10 + event_count * 2, 1)


def risk_level(score: float) -> str:
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 30:
        return "medium"
    return "low"


def decide_action(level: str) -> dict:
    """Реагирование зависит от уровня (Блок А)."""
    if level == "critical":
        return {"block": True, "notify": True, "log": True}
    if level == "high":
        return {"block": False, "notify": True, "log": True}
    return {"block": False, "notify": False, "log": True}


def correlate(logs: list[dict], intel: dict[str, dict]) -> list[dict]:
    """Сопоставление логов Suricata и threat intel по src_ip."""
    counts = Counter(log["src_ip"] for log in logs)
    threats = []
    for ip, event_count in counts.items():
        info = intel.get(ip, {})
        cvss = float(info.get("cvss") or 0.0)
        malicious = int(info.get("malicious_count") or 0)
        score = risk_score(cvss, malicious, event_count)
        level = risk_level(score)
        threats.append({
            "ip": ip,
            "event_count": event_count,
            "cvss": cvss,
            "malicious_count": malicious,
            "risk_score": score,
            "risk_level": level,
            "action": decide_action(level),
        })
    return sorted(threats, key=lambda t: t["risk_score"], reverse=True)
