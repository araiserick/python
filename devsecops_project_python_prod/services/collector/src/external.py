import logging
import random

import httpx

from .config import settings
from .models import ThreatIntelData

logger = logging.getLogger(__name__)


class ThreatIntelClient:
    def __init__(self):
        self.use_mock = settings.use_mock_data
        self.timeout = settings.api_timeout

    async def get_ip_reputation(self, ip: str) -> ThreatIntelData | None:
        if self.use_mock or not settings.virustotal_api_key:
            return self._mock_ip_data(ip)

        try:
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                    headers={"x-apikey": settings.virustotal_api_key},
                )
                resp.raise_for_status()
                data = resp.json()
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return ThreatIntelData(
                    ip=ip, malicious_count=stats.get("malicious", 0), source="virustotal"
                )
        except Exception as e:
            logger.error(f"VT API error for {ip}: {e}")
            return None

    def _mock_ip_data(self, ip: str) -> ThreatIntelData:
        return ThreatIntelData(
            ip=ip,
            cvss=round(random.uniform(3.0, 9.8), 1),
            malicious_count=random.randint(0, 50),
            source="mock",
        )

    async def batch_query(self, ips: list[str]) -> dict[str, ThreatIntelData]:
        return {ip: data for ip in ips if (data := await self.get_ip_reputation(ip))}
