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

def apply_patch(path: Path, original: str, new_content: str, verify, confirm: bool = True) -> bool:
    if path.read_text() != original:
        print("Fichier modifié entre-temps : abandon.")
        return False
    if confirm and input("\nAppliquer ce patch ? (o/n) ").strip().lower() != "o":
        print("Patch rejeté.")
        return False
    ignore = path.parent / ".dockerignore"
    if not ignore.exists():
        ignore.write_text(".secdevbot\n.secdevbot_cache\n.git\n.env\n")
    snapshots = path.parent / ".secdevbot" / "snapshots"
    snapshots.mkdir(parents=True, exist_ok=True)
    backup = snapshots / f"{path.name}.{datetime.now():%Y%m%d-%H%M%S-%f}"
    shutil.copy2(path, backup)
    valid = False
    try:
        path.write_text(new_content)
        valid = (run(["docker", "build", "-t", TAG, "-f", str(path), str(path.parent)], 900)
                 and run(["docker", "run", "--rm", "--network", "none", TAG], 60)
                 and verify())
    finally:
        if not valid:
            shutil.copy2(backup, path)
            print("Échec : Dockerfile d'origine restauré.")
    if valid:
        print(f"Correction validée. Sauvegarde : {backup}")
    return valid
