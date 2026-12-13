import json
import subprocess
import sys
from pathlib import Path
from backend.ai.remediate import remediate
from backend.apply import apply_patch

SUPPORTED = {"DL3007", "DL3000", "DL3025"}

def scan(path: Path) -> list[dict]:
    p = subprocess.run(
        ["docker", "run", "--rm", "-i", "hadolint/hadolint",
         "hadolint", "--format", "json", "-"],
        input=path.read_text(), capture_output=True, text=True, timeout=120)
    if not p.stdout.strip():
        raise RuntimeError(f"Hadolint a échoué : {p.stderr}")
    return [{"tool": "hadolint", "rule": f["code"], "line": f["line"],
             "message": f["message"]} for f in json.loads(p.stdout)]

if __name__ == "__main__":
    path = Path(sys.argv[1])
    findings = scan(path)
    print(f"{len(findings)} finding(s)")
    for f in findings:
        print(f"\n[{f['rule']}] ligne {f['line']} : {f['message']}")
        if f["rule"] not in SUPPORTED:
            print("-> vérification manuelle (règle pas encore gérée)")
            continue
        original = path.read_text()
        res = remediate(f, original)
        print(res.get("diff") or res)
        if res["ok"] and res["diff"]:
            if apply_patch(path, original, f["line"], res["nouvelle_ligne"]):
                left = [x["rule"] for x in scan(path)]
                print("Rescan :", "DL3007 corrigé" if f["rule"] not in left else "toujours présent", left)
