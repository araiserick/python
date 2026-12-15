import time

import httpx
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .config import settings

app = FastAPI(title="Threat Monitor Gateway")
bearer = HTTPBearer(auto_error=False)
ROUTES = {"collector": settings.collector_url, "analyzer": settings.analyzer_url,
          "responder": settings.responder_url, "reporter": settings.reporter_url}


def make_token(sub: str) -> str:
    return jwt.encode({"sub": sub, "exp": int(time.time()) + 3600}, settings.jwt_secret, algorithm="HS256")


def auth(cred: HTTPAuthorizationCredentials | None = Depends(bearer)):  # noqa: B008
    if cred is None:
        raise HTTPException(401, "missing token")
    try:
        return jwt.decode(cred.credentials, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid token") from None


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "gateway"}


@app.post("/auth/login")
async def login(body: dict):
    if body.get("username") == settings.admin_user and body.get("password") == settings.admin_password:
        return {"access_token": make_token(body["username"]), "token_type": "bearer"}
    raise HTTPException(401, "bad credentials")


@app.get("/api/{service}/{path:path}")
async def proxy(service: str, path: str, request: Request, _: dict = Depends(auth)):  # noqa: B008
    if service not in ROUTES:
        raise HTTPException(404, "unknown service")
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(f"{ROUTES[service]}/{path}", params=request.query_params)
    return r.json()


@app.post("/api/pipeline")
async def pipeline(_: dict = Depends(auth)):  # noqa: B008
    """Sync-оркестрация: collector→analyzer→responder→reporter."""
    async with httpx.AsyncClient(timeout=20) as c:
        logs = (await c.get(f"{settings.collector_url}/api/v1/logs")).json()
        ips = sorted({x["src_ip"] for x in logs})
        intel = {}
        for ip in ips:
            intel[ip] = (await c.get(f"{settings.collector_url}/api/v1/ip/{ip}")).json()
        threats = (await c.post(f"{settings.analyzer_url}/analyze", json={"logs": logs, "intel": intel})).json()["threats"]
        actions = (await c.post(f"{settings.responder_url}/respond", json={"threats": threats})).json()["actions"]
        report = (await c.post(f"{settings.reporter_url}/report", json={"threats": threats})).json()
    return {"threats": threats, "actions": actions, "report": report}
