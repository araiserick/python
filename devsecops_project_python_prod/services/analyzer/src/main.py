import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import bus
from .models import EventBatch
from .scoring import correlate

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("analyzer")


async def worker():
    while True:
        batch = await bus.consume("q:analyze")
        if batch is None:
            continue
        threats = correlate(batch.get("logs", []), batch.get("intel", {}))
        await bus.publish("q:respond", {"threats": threats})
        await bus.publish("q:report", {"threats": threats})
        log.info("analyzed %d threats", len(threats))


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(worker())
    yield
    task.cancel()


app = FastAPI(title="Threat Monitor Analyzer", lifespan=lifespan)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "analyzer"}


@app.post("/analyze")
async def analyze(batch: EventBatch):
    return {"threats": correlate(batch.logs, batch.intel)}
