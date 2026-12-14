"""Historique des analyses dans SQLite (.secdevbot/history.db)."""
import json
import sqlite3
from pathlib import Path

DB = Path(".secdevbot") / "history.db"


class History(dict):
    """Un dictionnaire qui enregistre chaque analyse dans la base."""

    def __init__(self):
        super().__init__()
        DB.parent.mkdir(exist_ok=True)
        self._run("CREATE TABLE IF NOT EXISTS analyses (id TEXT PRIMARY KEY, data TEXT, "
                  "created TEXT DEFAULT CURRENT_TIMESTAMP)")
        for key, data in self._run("SELECT id, data FROM analyses ORDER BY rowid"):
            analysis = json.loads(data)
            if analysis["status"] == "running":   # interrompue par un arrêt de l'API
                analysis.update(status="error", error="Analyse interrompue.")
            super().__setitem__(key, analysis)

    def _run(self, sql, params=()):
        db = sqlite3.connect(DB)
        try:
            with db:
                return db.execute(sql, params).fetchall()
        finally:
            db.close()

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        self._run("INSERT INTO analyses (id, data) VALUES (?, ?) "
                  "ON CONFLICT(id) DO UPDATE SET data = excluded.data",
                  (key, json.dumps(value)))
