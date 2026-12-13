import difflib
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path

from backend.orchestrator import run_analysis_pipeline

def scan(path: Path):
    report = run_analysis_pipeline(str(path), Path(".secdevbot_cache"), only=("kics",))
    art = next((a for a in report.artifacts if a.artifact_type == "docker-compose"), None)
    if art is None or art.coverage_gaps or not any(e.status == "ok" for e in art.executions):
        raise RuntimeError("Analyse Compose incomplète.")
    return art.correlated_findings

def indent(s: str) -> int:
    return len(s) - len(s.lstrip())

def fix(topic: str, text: str, line: int) -> tuple[str, str] | None:
    lines = text.splitlines()
    i = line - 1
    if not 0 <= i < len(lines):
        return None
    l = lines[i]
    note = ""
    if topic == "compose_privileged" and (m := re.match(r"(\s*privileged:\s*)true\s*$", l)):
        lines[i] = m[1] + "false"
        note = "Vérifier que le service n'a pas besoin de ce mode."
    elif topic == "compose_ports_all_interfaces":
        first = i + 1 if l.strip() == "ports:" else i
        changed = False
        for j in range(first, len(lines)):
            item = lines[j]
            if not item.strip().startswith("-") or indent(item) < indent(l):
                break
            m = re.match(r"""(\s*-\s*)(["']?)(\d+:\d+(?:/(?:tcp|udp))?)\2\s*$""", item)
            if m:
                lines[j] = f'{m[1]}"127.0.0.1:{m[3]}"'
                changed = True
        if not changed:
            return None
        note = "Le service ne sera plus accessible depuis le réseau."
    elif topic == "secret_in_env" and (m := re.match(
            r"(\s*-\s*)([A-Za-z_]\w*)=([^$\s].*)$", l)):
        lines[i] = f"{m[1]}{m[2]}=${{{m[2]}:?}}"
        note = f"Définir {m[2]} hors du dépôt et changer ce secret, déjà exposé."
    elif topic == "compose_docker_socket" and re.match(r"""\s*-\s*["']?/var/run/docker\.sock:""", l):
        del lines[i]
        if i and lines[i - 1].strip() == "volumes:":
            nxt = lines[i] if i < len(lines) else ""
            if not (nxt.strip().startswith("-") and indent(nxt) >= indent(lines[i - 1])):
                del lines[i - 1]
        note = "Le service perdra l'accès à Docker : vérifier qu'il n'en a pas besoin."
    elif topic == "compose_no_new_privileges" and l.rstrip().endswith(":") and i + 1 < len(lines):
        pad = indent(lines[i + 1])
        block = []
        for x in lines[i + 1:]:
            if x.strip() and indent(x) <= indent(l):
                break
            block.append(x.strip())
        if pad <= indent(l) or any(x.startswith("security_opt:") for x in block):
            return None
        lines[i + 1:i + 1] = [" " * pad + "security_opt:",
                              " " * (pad + 2) + "- no-new-privileges:true"]
    else:
        return None
    return "\n".join(lines) + "\n", note

def config_ok(path: Path, content: str) -> bool:
    env = dict(os.environ)
    for name in re.findall(r"\$\{(\w+):\?", content):
        env[name] = "valeur-de-test"
    return subprocess.run(["docker", "compose", "-f", str(path), "config", "-q"],
                          env=env, timeout=60).returncode == 0

def mask(diff: str) -> str:
    return re.sub(r"(?im)^(-.*(?:PASSWORD|SECRET|TOKEN|KEY)\w*[=:]\s*).+$", r"\1********", diff)

def apply(path: Path, original: str, new: str, topic: str, before: Counter) -> bool:
    if path.read_text() != original:
        print("Fichier modifié entre-temps : abandon.")
        return False
    if input("\nAppliquer ce patch ? (o/n) ").strip().lower() != "o":
        return False
    snapshots = path.parent / ".secdevbot" / "snapshots"
    snapshots.mkdir(parents=True, exist_ok=True)
    backup = snapshots / f"{path.name}.{datetime.now():%Y%m%d-%H%M%S-%f}"
    shutil.copy2(path, backup)
    valid = False
    try:
        path.write_text(new)
        if config_ok(path, new):
            after = scan(path)
            now = Counter(f.topic for f in after)
            worse = [f.topic for f in after
                     if f.severity in ("HIGH", "CRITICAL") and now[f.topic] > before[f.topic]]
            valid = now[topic] < before[topic] and not worse
    finally:
        if not valid:
            shutil.copy2(backup, path)
            print("Échec : fichier d'origine restauré.")
    if valid:
        print("Correction validée (contrôle statique).")
    return valid

def main(path: Path):
    done = set()
    while True:
        findings = scan(path)
        f = next((x for x in findings if x.fingerprint not in done), None)
        if f is None:
            break
        done.add(f.fingerprint)
        print(f"\n[{f.severity}] {f.topic} (ligne {f.start_line})")
        original = path.read_text()
        res = fix(f.topic, original, f.start_line or 0)
        if res is None:
            print("-> vérification manuelle")
            continue
        new, note = res
        print(mask("\n".join(difflib.unified_diff(original.splitlines(), new.splitlines(),
                                                  path.name, "propose", lineterm=""))))
        if note:
            print("Attention :", note)
        apply(path, original, new, f.topic, Counter(x.topic for x in findings))

if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
