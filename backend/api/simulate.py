"""API avec une analyse simulée (sans scanners ni IA), pour développer vite."""
import time
import uuid

from backend.services import proposals
from backend.api.main import app  # noqa: F401


def analyser(dockerfile: str) -> dict:
    time.sleep(5)
    pid = uuid.uuid4().hex
    proposals.PROPOSALS[pid] = {"status": "pending"}   # rejet possible, pas l'approbation
    return {"status": "done", "complete": True, "findings": [
        {"fingerprint": "d8af43a7b62d", "topic": "unpinned_latest_tag", "severity": "MEDIUM",
         "rule_ids": ["DL3007"], "line": 1, "explanation": "(simulation) Fixer la version.",
         "proposal": {"id": pid, "diff": "-FROM python:latest\n+FROM python:3.13",
                      "status": "pending"}}]}


def approuver(pid: str) -> str:
    raise ValueError("Approbation désactivée en mode simulation.")


proposals.analyser = analyser
proposals.approuver = approuver
