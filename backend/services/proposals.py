import difflib
import threading
import uuid
from pathlib import Path

from backend.pipeline import scan
from backend.ai.remediate import remediate
from backend.ai.fix_user import add_user, explain
from backend.apply import apply_patch

ROOT = Path.cwd().resolve()
PROPOSALS: dict[str, dict] = {}   # en mémoire ; SQLite plus tard
LOCK = threading.Lock()           # une seule analyse ou un seul build à la fois

def _build(f, content: str) -> tuple[str | None, str]:
    rule = next((r for r in ("DL3007", "DL3025", "DL3000") if r in f.rule_ids), None)
    if rule:
        res = remediate({"tool": "hadolint", "rule": rule, "line": f.start_line,
                         "message": f.messages[0]}, content)
        if not res["ok"]:
            return None, f.remediation_hint
        lines = content.splitlines()
        lines[f.start_line - 1] = res["nouvelle_ligne"]
        return "\n".join(lines) + "\n", res.get("explication", f.remediation_hint)
    if f.topic == "root_user":
        return add_user(content), explain(f.messages, f.rule_ids)
    return None, f.remediation_hint

def analyser(dockerfile: str) -> dict:
    path = (ROOT / dockerfile).resolve()
    if not path.is_relative_to(ROOT) or not path.is_file():
        raise ValueError("Fichier hors du projet ou introuvable.")
    with LOCK:
        original = path.read_text()
        findings = scan(path)
        results = []
        for f in findings:
            new, explanation = _build(f, original)
            proposal = None
            if new and new != original:
                pid = uuid.uuid4().hex
                diff = "\n".join(difflib.unified_diff(
                    original.splitlines(), new.splitlines(),
                    "Dockerfile", "Dockerfile.propose", lineterm=""))
                PROPOSALS[pid] = {"path": path, "original": original, "new": new,
                                  "topic": f.topic, "status": "pending",
                                  "before": {x.topic for x in findings}}
                proposal = {"id": pid, "diff": diff, "status": "pending"}
            results.append({"fingerprint": f.fingerprint, "topic": f.topic,
                            "severity": f.severity, "rule_ids": f.rule_ids,
                            "line": f.start_line, "explanation": explanation,
                            "proposal": proposal})
    return {"analysis_id": uuid.uuid4().hex, "status": "done",
            "complete": True, "findings": results}

def _pending(pid: str) -> dict:
    p = PROPOSALS.get(pid)
    if p is None or p["status"] != "pending":
        raise ValueError("Proposition inconnue ou déjà traitée.")
    return p

def rejeter(pid: str) -> str:
    with LOCK:
        _pending(pid)["status"] = "rejected"
    return "rejected"

def approuver(pid: str) -> str:
    with LOCK:
        p = _pending(pid)
        if p["path"].read_text() != p["original"]:
            p["status"] = "stale"
            return "stale"

        def verify() -> bool:
            after = scan(p["path"])
            worse = [x for x in after if x.topic not in p["before"]
                     and x.severity in ("HIGH", "CRITICAL")]
            return p["topic"] not in {x.topic for x in after} and not worse

        p["status"] = "applying"
        ok = False
        try:
            ok = apply_patch(p["path"], p["original"], p["new"], verify, confirm=False)
        finally:
            p["status"] = "validated" if ok else "restored"
        return p["status"]
