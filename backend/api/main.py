"""API locale SecDevBot (contrat : docs/api.md). Lancer depuis la racine du dépôt."""
import os
import secrets
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, FastAPI, Header, HTTPException
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel

from backend.services import proposals
from backend.api.history import History

TOKEN = os.environ.get("SECDEVBOT_TOKEN") or secrets.token_urlsafe(24)
ANALYSES = History()


def check_token(x_token: str = Header(default="")):
    if not secrets.compare_digest(x_token.encode(), TOKEN.encode()):
        raise HTTPException(401, "Jeton invalide")


app = FastAPI(title="SecDevBot")
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
api = APIRouter(prefix="/api", dependencies=[Depends(check_token)])


class AnalysisRequest(BaseModel):
    dockerfile: str   # chemin relatif au projet, ex. tests/samples/Dockerfile


def run_analysis(analysis_id: str, dockerfile: str):
    try:
        result = proposals.analyser(dockerfile)
        ANALYSES[analysis_id] = {**result, "analysis_id": analysis_id}
    except Exception as exc:
        ANALYSES[analysis_id] = {"analysis_id": analysis_id, "status": "error",
                                 "complete": False, "error": str(exc), "findings": []}


@api.post("/analyses", status_code=202)
def create_analysis(body: AnalysisRequest, tasks: BackgroundTasks):
    analysis_id = uuid.uuid4().hex
    ANALYSES[analysis_id] = {"analysis_id": analysis_id, "status": "running",
                             "complete": False, "findings": []}
    tasks.add_task(run_analysis, analysis_id, body.dockerfile)
    return {"analysis_id": analysis_id}


@api.get("/analyses")
def list_analyses():
    return [{"analysis_id": key, "status": a["status"], "findings": len(a["findings"])}
            for key, a in reversed(list(ANALYSES.items()))]


@api.get("/analyses/{analysis_id}")
def get_analysis(analysis_id: str):
    if analysis_id not in ANALYSES:
        raise HTTPException(404, "Analyse inconnue")
    return ANALYSES[analysis_id]


def decide(action, proposal_id: str):
    try:
        status = action(proposal_id)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    for analysis in ANALYSES.values():
        for finding in analysis["findings"]:
            if (finding.get("proposal") or {}).get("id") == proposal_id:
                finding["proposal"]["status"] = status
                ANALYSES[analysis["analysis_id"]] = analysis
    return {"status": status}


@api.post("/proposals/{proposal_id}/approve")
def approve(proposal_id: str):
    return decide(proposals.approuver, proposal_id)


@api.post("/proposals/{proposal_id}/reject")
def reject(proposal_id: str):
    return decide(proposals.rejeter, proposal_id)


app.include_router(api)
print(f"Jeton de session : {TOKEN}")


# --- Progression en temps réel ---
import asyncio
import time

from fastapi import WebSocket, WebSocketDisconnect


@app.websocket("/api/ws/{analysis_id}")
async def progression(ws: WebSocket, analysis_id: str):
    await ws.accept()
    try:
        # Le premier message est le jeton (pas dans l'URL, qui finit dans les logs).
        token = await asyncio.wait_for(ws.receive_text(), timeout=5)
        if not secrets.compare_digest(token.encode(), TOKEN.encode()) or analysis_id not in ANALYSES:
            await ws.close(code=1008)
            return
        start = time.monotonic()
        while True:
            analysis = ANALYSES[analysis_id]
            await ws.send_json({"status": analysis["status"],
                                "seconds": int(time.monotonic() - start),
                                "findings": len(analysis["findings"]),
                                "error": analysis.get("error")})
            if analysis["status"] != "running":
                break
            await asyncio.sleep(2)
        await ws.close()
    except (WebSocketDisconnect, asyncio.TimeoutError):
        pass


# --- Dashboard ---
from fastapi.responses import FileResponse


@app.get("/", include_in_schema=False)
def dashboard():
    return FileResponse("frontend/index.html")
