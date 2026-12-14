"""CLI SecDevBot : python -m cli <commande> (depuis la racine du dépôt)."""
import argparse
import difflib
import json
import os
import secrets
import shutil
import signal
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

URL = "http://127.0.0.1:5000/api"
STATE = Path(".secdevbot")
TOKEN_FILE, PID_FILE = STATE / "token", STATE / "server.pid"


def api(path, method="GET", body=None):
    token = TOKEN_FILE.read_text() if TOKEN_FILE.exists() else ""
    request = urllib.request.Request(
        URL + path, method=method, data=json.dumps(body).encode() if body else None,
        headers={"Content-Type": "application/json", "x-token": token})
    try:
        return json.load(urllib.request.urlopen(request))
    except urllib.error.HTTPError as e:
        sys.exit(f"Erreur {e.code} : {e.read().decode()}")
    except urllib.error.URLError:
        sys.exit("Serveur injoignable. Lancez : python -m cli start")


def find(prefix):
    matches = [a for a in api("/analyses") if a["analysis_id"].startswith(prefix)]
    if len(matches) != 1:
        sys.exit("Identifiant introuvable ou ambigu (voir : history).")
    return api("/analyses/" + matches[0]["analysis_id"])


def init(_):
    STATE.mkdir(exist_ok=True)
    print("Dossier .secdevbot prêt.")


def doctor(_):
    for tool in ("docker", "ollama", "hadolint", "checkov", "trivy"):
        print(f"{'OK      ' if shutil.which(tool) else 'ABSENT  '}{tool}")


def start(args):
    STATE.mkdir(exist_ok=True)
    token = secrets.token_urlsafe(24)
    TOKEN_FILE.touch(mode=0o600)
    TOKEN_FILE.write_text(token)
    PID_FILE.write_text(str(os.getpid()))   # execve garde le même PID
    module = "backend.api.simulate:app" if args.simulate else "backend.api.main:app"
    os.execve(sys.executable, [sys.executable, "-m", "uvicorn", module,
              "--host", "127.0.0.1", "--port", "5000"],
              {**os.environ, "SECDEVBOT_TOKEN": token})


def stop(_):
    try:
        pid = int(PID_FILE.read_text())
        if b"uvicorn" not in Path(f"/proc/{pid}/cmdline").read_bytes():
            raise ProcessLookupError
        os.kill(pid, signal.SIGINT)
        print("Serveur arrêté.")
    except (FileNotFoundError, ProcessLookupError, ValueError):
        print("Aucun serveur en cours.")


def scan(args):
    key = api("/analyses", "POST", {"dockerfile": args.dockerfile})["analysis_id"]
    start_time = time.time()
    while (a := api("/analyses/" + key))["status"] == "running":
        print(f"\rAnalyse en cours : {int(time.time() - start_time)} s", end="", flush=True)
        time.sleep(2)
    print()
    show(a)


def show(a):
    print(f"Analyse {a['analysis_id'][:8]} : {a['status']} {a.get('error', '')}")
    for f in a["findings"]:
        p = f["proposal"]
        print(f"  {f['severity']:8} ligne {f['line']}  {f['topic']}"
              f"  [{'correction ' + p['status'] if p else 'manuel'}]")


def history(_):
    for a in api("/analyses"):
        print(f"{a['analysis_id'][:8]}  {a['status']:8} {a['findings']} problème(s)")


def diff(args):
    for f in find(args.id)["findings"]:
        if f["proposal"]:
            print(f"# {f['topic']}\n{f['proposal']['diff']}\n")


def fix(args):
    for f in find(args.id)["findings"]:
        p = f["proposal"]
        if not p or p["status"] != "pending":
            continue
        print(f"\n# {f['topic']}\n{p['diff']}")
        answer = input("Appliquer (o), rejeter (r), passer (Entrée) ? ").strip().lower()
        if answer in ("o", "r"):
            action = "approve" if answer == "o" else "reject"
            print("Statut :", api(f"/proposals/{p['id']}/{action}", "POST")["status"])


def restore(args):
    path = Path(args.dockerfile).resolve()
    if not path.is_relative_to(Path.cwd()):
        sys.exit("Fichier hors du projet.")
    backups = sorted((path.parent / ".secdevbot" / "snapshots").glob(path.name + ".*"))
    if not backups:
        sys.exit("Aucune sauvegarde pour ce fichier.")
    changes = list(difflib.unified_diff(path.read_text().splitlines(),
                   backups[-1].read_text().splitlines(), "actuel", "sauvegarde", lineterm=""))
    if not changes:
        sys.exit("Le fichier est déjà identique à la dernière sauvegarde.")
    print("\n".join(changes))
    if input("Restaurer (o/n) ? ").strip().lower() == "o":
        shutil.copy2(backups[-1], path)
        print("Fichier restauré.")


def report(args):
    a = find(args.id)
    print(f"# Rapport SecDevBot {a['analysis_id'][:8]}\n")
    for f in a["findings"]:
        print(f"## {f['severity']} : {f['topic']} (ligne {f['line']})\n\n{f['explanation']}\n")


parser = argparse.ArgumentParser(prog="secdevbot")
sub = parser.add_subparsers(required=True)
for function, argument in ((init, None), (doctor, None), (start, None), (stop, None),
                           (scan, "dockerfile"), (history, None), (diff, "id"), (fix, "id"),
                           (restore, "dockerfile"), (report, "id")):
    command = sub.add_parser(function.__name__)
    command.set_defaults(run=function)
    if argument:
        command.add_argument(argument)
    if function is start:
        command.add_argument("--simulate", action="store_true")
args = parser.parse_args()
args.run(args)
