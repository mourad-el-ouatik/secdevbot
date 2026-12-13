import json
import time
from backend.ai.remediate import MODEL, remediate

def froms(tail="", image="python:latest", prefix="FROM"):
    line = f"{prefix} {image}{tail}"
    ok = [f"{prefix} python:3.13{tail}", f"{prefix} python:3.13-slim{tail}"]
    return ("DL3007", line, ok)

CASES = [froms(t) for t in (" AS base", " as deps", " AS test_stage", " AS final", "  AS web")]
CASES += [froms(), froms(prefix="From"), froms(image="docker.io/library/python:latest"),
          froms(prefix="FROM --platform=linux/amd64"), froms(" AS api-v2")]
CASES += [("DL3007", f"FROM {i}", None) for i in (
    "ubuntu:latest", "redis:latest", "ghcr.io/acme/python:latest", "python-custom:latest")]
CASES += [("DL3025", a, [b]) for a, b in (
    ("CMD python manage.py runserver", 'CMD ["python", "manage.py", "runserver"]'),
    ("CMD flask run --host 0.0.0.0", 'CMD ["flask", "run", "--host", "0.0.0.0"]'),
    ("ENTRYPOINT python -u worker.py", 'ENTRYPOINT ["python", "-u", "worker.py"]'),
    ("CMD uvicorn api:app --port 80", 'CMD ["uvicorn", "api:app", "--port", "80"]'),
    ("CMD celery -A tasks worker", 'CMD ["celery", "-A", "tasks", "worker"]'),
    ('CMD python -c "print(1)"', 'CMD ["python", "-c", "print(1)"]'))]
CASES += [("DL3025", "CMD python app.py $PORT", None),
          ("DL3025", "CMD python init.py && python app.py", None)]
CASES += [("DL3000", f"WORKDIR {a}", [f"WORKDIR {b}"]) for a, b in (
    ("src", "/src"), ("opt/api", "/opt/api"), ("./web", "/web"),
    ("var/www/html", "/var/www/html"), ("build/", "/build"), ("a/../b", "/b"),
    ("home/app", "/home/app"))]
CASES += [("DL3000", "WORKDIR $APP_HOME", None)]

def norm(s):
    return " ".join(s.split()).replace("docker.io/library/", "").replace('", "', '","')

results, start = {}, time.time()
for n, (rule, line, expected) in enumerate(CASES, 1):
    finding = {"tool": "hadolint", "rule": rule, "line": 2, "message": rule}
    res = remediate(finding, f"# test\n{line}")
    good = (not res["ok"]) if expected is None else (
        res["ok"] and norm(res["nouvelle_ligne"]) in map(norm, expected))
    results.setdefault(rule, []).append(good)
    print(f"{n:2} {'OK' if good else 'KO'} {rule} {line} -> {res.get('nouvelle_ligne', res.get('erreur'))}")

print(f"\nModèle : {MODEL}")
for rule, r in results.items():
    print(f"{rule} : {sum(r)}/{len(r)}")
print(f"Total : {sum(map(sum, results.values()))}/{len(CASES)} | "
      f"{(time.time() - start) / len(CASES):.1f} s par cas")
