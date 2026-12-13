import json
import os
from pathlib import Path

CARDS = json.loads((Path(__file__).parent / "knowledge.json").read_text(encoding="utf-8"))

def context(*rule_ids: str) -> str:
    if os.environ.get("RAG", "1") == "0":
        return ""
    found = [f"{r} : {CARDS[r]}" for r in rule_ids if r in CARDS]
    return "\nFiche de référence :\n" + "\n".join(found) if found else ""
