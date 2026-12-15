import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import bus
from .analyzer import correlate
from .generate import fetch_collector
from .report import save_report, save_charts

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("reporter")
LATEST = {"threats": []}


def build(threats):
    rp = save_report(threats, "/tmp/reports")
    charts = save_charts(threats, "/tmp/reports")
    LATEST["threats"] = threats
    return {"threat_count": len(threats), "threats": threats, "report": rp, "charts": charts}


async def worker():
    while True:
        batch = await bus.consume("q:report")
        if batch is None:
            continue
        build(batch.get("threats", []))
        log.info("report refreshed from bus")


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(worker())
    yield
    task.cancel()


app = FastAPI(title="Threat Monitor Reporter", lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "reporter"}


@app.get("/latest")
async def latest():
    return LATEST


@app.post("/report")
async def make_report(payload: dict | None = None):
    if payload and payload.get("threats"):
        threats = payload["threats"]
    elif payload and payload.get("logs"):
        threats = correlate(payload["logs"], payload.get("intel", {}))
    else:
        url = os.getenv("COLLECTOR_URL", "http://threat-monitor-collector:8000")
        logs, intel = await asyncio.to_thread(fetch_collector, url)
        threats = correlate(logs, intel)
    return build(threats)
