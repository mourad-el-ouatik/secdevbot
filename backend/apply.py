import shutil
import subprocess
from datetime import datetime
from pathlib import Path

TAG = "secdevbot-test"

def run(cmd: list[str], timeout: int) -> bool:
    try:
        return subprocess.run(cmd, timeout=timeout).returncode == 0
    except subprocess.TimeoutExpired:
        return False

def apply_patch(path: Path, original: str, line: int, new_line: str) -> bool:
    if path.read_text() != original:
        print("Fichier modifié entre-temps : abandon.")
        return False
    if input("\nAppliquer ce patch ? (o/n) ").strip().lower() != "o":
        print("Patch rejeté.")
        return False

    snapshots = path.parent / ".secdevbot" / "snapshots"
    snapshots.mkdir(parents=True, exist_ok=True)
    backup = snapshots / f"{path.name}.{datetime.now():%Y%m%d-%H%M%S-%f}"
    shutil.copy2(path, backup)

    lines = original.splitlines(keepends=True)
    ending = "\n" if lines[line - 1].endswith("\n") else ""
    lines[line - 1] = new_line + ending
    valid = False
    try:
        path.write_text("".join(lines))
        valid = (
            run(["docker", "build", "-t", TAG, "-f", str(path), str(path.parent)], 900)
            and run(["docker", "run", "--rm", "--network", "none", TAG], 60)
        )
    finally:
        if not valid:
            shutil.copy2(backup, path)
            print("Échec : Dockerfile d'origine restauré.")
    if valid:
        print(f"Build et démarrage OK. Sauvegarde : {backup}")
    return valid
