import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import bus
from .models import ThreatBatch

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("responder")


def act(threat: dict) -> dict:
    a = threat["action"]
    ip = threat["ip"]
    if a.get("block"):
        log.warning("[BLOCK] IP %s blocked (level=%s score=%s)", ip, threat["risk_level"], threat["risk_score"])
    elif a.get("notify"):
        log.info("[NOTIFY] alert for IP %s (level=%s)", ip, threat["risk_level"])
    else:
        log.info("[LOG] IP %s journaled (level=%s)", ip, threat["risk_level"])
    return {"ip": ip, **a}


async def worker():
    while True:
        batch = await bus.consume("q:respond")
        if batch is None:
            continue
        actions = [act(t) for t in batch.get("threats", [])]
        await bus.publish("q:actions", {"actions": actions})


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(worker())
    yield
    task.cancel()


app = FastAPI(title="Threat Monitor Responder", lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "responder"}


@app.post("/respond")
async def respond(batch: ThreatBatch):
    return {"actions": [act(t.model_dump()) for t in batch.threats]}
