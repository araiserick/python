from pydantic import BaseModel
from datetime import datetime

class SuricataLog(BaseModel):
    timestamp: datetime
    src_ip: str
    dest_ip: str
    src_port: int | None = None
    dest_port: int | None = None
    signature: str
    category: str

class ThreatIntelData(BaseModel):
    ip: str
    cvss: float = 0.0
    malicious_count: int = 0
    source: str
