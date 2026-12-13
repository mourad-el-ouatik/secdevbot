from backend.ai.remediate import remediate

# (règle, ligne fautive, ligne attendue)
CASES = [
    ("DL3025", "CMD python app.py", 'CMD ["python", "app.py"]'),
    ("DL3025", "CMD python -m http.server 8000", 'CMD ["python", "-m", "http.server", "8000"]'),
    ("DL3025", "ENTRYPOINT gunicorn main:app", 'ENTRYPOINT ["gunicorn", "main:app"]'),
    ("DL3000", "WORKDIR app", "WORKDIR /app"),
    ("DL3000", "WORKDIR usr/src/app", "WORKDIR /usr/src/app"),
    ("DL3000", "WORKDIR ./data", "WORKDIR /data"),
]

def norm(s: str) -> str:
    return "".join(s.split())

ok = 0
for rule, line, expected in CASES:
    finding = {"tool": "hadolint", "rule": rule, "line": 2, "message": rule}
    res = remediate(finding, f"FROM python:3.13\n{line}")
    got = res.get("nouvelle_ligne", res.get("erreur", ""))
    success = res["ok"] and norm(got) == norm(expected)
    ok += success
    print(f"{'OK ' if success else 'KO '} {rule}  {line:34} -> {got}")
print(f"Réussite : {ok}/{len(CASES)}")
