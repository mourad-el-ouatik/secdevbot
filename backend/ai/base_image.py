import difflib
import subprocess
import sys
from pathlib import Path

from backend.ai.priority import prioritize, scan_image
from backend.apply import apply_patch
from backend.pipeline import scan

SOURCES = {"python:latest", "python:3.13", "python:3.13-slim"}
TARGET = "python:3.13-slim"

def digest(image: str) -> str:
    subprocess.run(["docker", "pull", "-q", image], check=True, timeout=900)
    out = subprocess.run(["docker", "image", "inspect", "--format",
                          "{{index .RepoDigests 0}}", image],
                         capture_output=True, text=True, check=True).stdout.strip()
    value = out.split("@")[-1]
    if not value.startswith("sha256:"):
        raise RuntimeError("Digest introuvable.")
    return value

def stats(image: str) -> str:
    v = prioritize(scan_image(image))
    return (f"{len(v)} vulnérabilités, {sum(x['kev'] for x in v)} KEV, "
            f"{sum(bool(x['corrige']) for x in v)} avec correctif")

def main(path: Path):
    original = path.read_text()
    lines = original.splitlines()
    froms = [i for i, l in enumerate(lines) if l.upper().startswith("FROM ")]
    if not froms:
        return print("Aucune instruction FROM.")
    i = froms[-1]
    parts = lines[i].split()
    current = parts[1]
    if current.split("@")[0] not in SOURCES or "@" in current:
        return print(f"Image non gérée ou déjà épinglée : {current}")

    pinned = f"{TARGET}@{digest(TARGET)}"
    parts[1] = pinned
    lines[i] = " ".join(parts)
    new = "\n".join(lines) + "\n"

    print(f"Avant : {current} -> {stats(current)}")
    print(f"Après : {TARGET} -> {stats(pinned)}")
    print("\n".join(difflib.unified_diff(original.splitlines(), lines,
                                         "Dockerfile", "Dockerfile.propose", lineterm="")))
    before = {f.topic for f in scan(path)}

    def verify() -> bool:
        worse = [f.topic for f in scan(path)
                 if f.topic not in before and f.severity in ("HIGH", "CRITICAL")]
        print(f"Nouveaux risques graves : {worse}")
        return not worse

    apply_patch(path, original, new, verify)

if __name__ == "__main__":
    main(Path(sys.argv[1]))
