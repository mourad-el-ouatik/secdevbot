import difflib
import sys
from pathlib import Path
from backend.orchestrator import run_analysis_pipeline
from backend.ai.remediate import remediate
from backend.ai.fix_user import add_user, explain
from backend.apply import apply_patch

def scan(path: Path):
    report = run_analysis_pipeline(str(path), Path(".secdevbot_cache"))
    if not report.artifacts or not report.global_summary.get("analysis_complete"):
        raise RuntimeError("Analyse incomplète : résultat non fiable.")
    return report.artifacts[0].correlated_findings

def propose(f, content: str) -> str | None:
    rule = next((r for r in ("DL3007", "DL3025", "DL3000") if r in f.rule_ids), None)
    if rule:
        res = remediate({"tool": "hadolint", "rule": rule, "line": f.start_line,
                         "message": f.messages[0]}, content)
        if not res["ok"]:
            return None
        lines = content.splitlines()
        lines[f.start_line - 1] = res["nouvelle_ligne"]
        return "\n".join(lines) + "\n"
    if f.topic == "root_user":
        print(explain(f.messages, f.rule_ids))
        return add_user(content)
    return None

def main(path: Path):
    done = set()
    while True:
        findings = scan(path)
        f = next((x for x in sorted(findings, key=lambda x: "DL3007" not in x.rule_ids)
                  if x.fingerprint not in done), None)
        if f is None:
            break
        done.add(f.fingerprint)
        print(f"\n[{f.severity}] {f.topic} ({', '.join(f.rule_ids)})")
        original = path.read_text()
        new = propose(f, original)
        if new is None or new == original:
            print("-> vérification manuelle :", f.remediation_hint)
            continue
        print("\n".join(difflib.unified_diff(original.splitlines(), new.splitlines(),
                                             "Dockerfile", "Dockerfile.propose", lineterm="")))
        before = {x.topic for x in findings}

        def verify() -> bool:
            after = scan(path)
            gone = f.topic not in {x.topic for x in after}
            worse = [x.topic for x in after
                     if x.topic not in before and x.severity in ("HIGH", "CRITICAL")]
            print(f"Rescan : corrigé={gone}, nouveaux risques graves={worse}")
            return gone and not worse

        apply_patch(path, original, new, verify)
    print("\nAnalyse terminée.")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
