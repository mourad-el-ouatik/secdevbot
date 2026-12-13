import json
from pathlib import Path
from backend.services.proposals import analyser, approuver

path = Path("tests/samples/Dockerfile")
original = path.read_text()
try:
    res = analyser(str(path))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    pid = next(f["proposal"]["id"] for f in res["findings"] if f["proposal"])
    print("Résultat :", approuver(pid))
    try:
        approuver(pid)
    except ValueError as e:
        print("Seconde approbation refusée :", e)
finally:
    path.write_text(original)
