# scanners/dockerfile_parser.py
"""Parseur de Dockerfile partage (detector, correlation) : instructions logiques avec plages de lignes et stages."""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

_INSTR_RE = re.compile(r"^\s*([A-Za-z]+)\b\s*(.*)$", re.S)
_HEREDOC_RE = re.compile(r"<<-?\s*[\"']?([A-Za-z_]\w*)[\"']?")


@dataclass(frozen=True)
class Instruction:
    index: int                       # rang (1..n) dans le fichier
    instruction: str                 # FROM, RUN, COPY...
    arguments: str
    start_line: int
    end_line: int
    raw_text: str                    # instruction complete sur une ligne logique
    stage_index: int = 0             # 0-based ; les instructions avant le 1er FROM (ARG) ont stage_index = -1
    stage_name: Optional[str] = None


def parse_instructions(text: str) -> list[Instruction]:
    """Gere : continuations ('\\' ou directive escape), commentaires internes, heredocs, directives de parseur."""
    lines = (text or "").splitlines()
    escape, i, directives, out = "\\", 0, True, []
    stage, stage_name = -1, None
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if directives:
            m = re.match(r"^#\s*escape\s*=\s*(\S)\s*$", stripped, re.I)
            if m:
                escape = m.group(1)
                i += 1
                continue
            if re.match(r"^#\s*\w+\s*=\s*\S+", stripped):
                i += 1
                continue
            directives = False
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        start, buf, cur = i + 1, [], raw
        while True:
            s = cur.rstrip()
            if s.endswith(escape):
                buf.append(s[:-1])
                i += 1
                while i < len(lines) and (not lines[i].strip() or lines[i].strip().startswith("#")):
                    i += 1
                if i >= len(lines):
                    break
                cur = lines[i]
                continue
            buf.append(s)
            i += 1
            break
        end = i                                           # i pointe deja sur la ligne suivante => end = derniere ligne (1-based)
        stmt = " ".join(p.strip() for p in buf).strip()
        m = _INSTR_RE.match(stmt)
        if not m:
            continue
        instr, args = m.group(1).upper(), m.group(2).strip()
        if instr in ("RUN", "COPY", "ADD"):
            hd = _HEREDOC_RE.search(args)
            if hd:                                        # le corps du heredoc fait partie de l'instruction
                while i < len(lines) and lines[i].strip() != hd.group(1):
                    i += 1
                i = min(i + 1, len(lines))
                end = i
        if instr == "FROM":
            stage += 1
            toks = [t for t in args.split() if not t.startswith("--")]
            stage_name = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else None
        out.append(Instruction(len(out) + 1, instr, args, start, max(end, start), stmt, stage, stage_name))
    return out
