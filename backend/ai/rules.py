import json
import posixpath
import shlex

def fix_line(rule: str, lines: list[str], i: int) -> str | None:
    parts = lines[i].split(maxsplit=1)
    if len(parts) != 2:
        return None
    instr, value = parts[0].upper(), parts[1].strip()

    if rule == "DL3025" and instr in ("CMD", "ENTRYPOINT"):
        if value.startswith("[") or any(c in value for c in "$|&;<>*?`~(){}#\\"):
            return None  # dépend du shell : vérification manuelle
        try:
            args = shlex.split(value)
        except ValueError:
            return None
        if not args or "=" in args[0]:
            return None
        return f"{instr} {json.dumps(args)}"

    if rule == "DL3000" and instr == "WORKDIR":
        if any(c in value for c in "$\"' ") or value.startswith("/"):
            return None
        base = "/"
        for line in lines[:i]:
            p = line.split()
            if p and p[0].upper() == "FROM":
                base = "/"
            elif len(p) == 2 and p[0].upper() == "WORKDIR":
                base = posixpath.join(base, p[1])
        return f"WORKDIR {posixpath.normpath(posixpath.join(base, value))}"
    return None
