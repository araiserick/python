from pydantic import BaseModel


class EventBatch(BaseModel):
    logs: list[dict]
    intel: dict[str, dict] = {}


class Threat(BaseModel):
    ip: str
    event_count: int
    cvss: float
    malicious_count: int
    risk_score: float
    risk_level: str
    action: dict


class ThreatBatch(BaseModel):
    threats: list[Threat]
