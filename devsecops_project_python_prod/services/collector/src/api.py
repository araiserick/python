import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException

from . import bus
from .config import settings
from .external import ThreatIntelClient
from .models import SuricataLog, ThreatIntelData
from .suricata import SuricataParser

logger = logging.getLogger(__name__)
parser = None
client = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global parser, client
    parser = SuricataParser(settings.logs_path)
    client = ThreatIntelClient()
    logger.info("Collector started")
    yield
    logger.info("Collector stopped")


app = FastAPI(title="Threat Monitor Collector", version="0.1.0", lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": settings.service_name}


@app.get("/api/v1/logs", response_model=list[SuricataLog])
async def get_logs():
    return parser.load_logs()


@app.get("/api/v1/ip/{ip}", response_model=ThreatIntelData)
async def get_ip_data(ip: str):
    data = await client.get_ip_reputation(ip)
    if not data:
        raise HTTPException(status_code=404, detail="No data")
    return data


@app.post("/collect")
async def collect():
    """Собрать батч и опубликовать в q:analyze (async-путь)."""
    logs = [x.model_dump(mode="json") for x in parser.load_logs()]
    ips = sorted({x["src_ip"] for x in logs})
    intel = {ip: d.model_dump(mode="json") for ip in ips if (d := await client.get_ip_reputation(ip))}
    await bus.publish("q:analyze", {"logs": logs, "intel": intel})
    return {"published": len(logs), "ips": len(ips)}
