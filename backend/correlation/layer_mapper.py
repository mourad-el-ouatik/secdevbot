# correlation/layer_mapper.py
"""
Correlation constat -> instruction Dockerfile -> couche d'image, avec NIVEAU DE CONFIANCE (HIGH / MEDIUM / LOW).

Dockerfile : recouvrement de lignes (HIGH), deduction par l'instruction precedente ou ancre logique du topic (MEDIUM).
Image      : chaque finding Trivy porte Layer.DiffID. Les entrees NON vides de l'historique de l'image (empty_layer=false)
             correspondent une a une aux DiffIDs (c'est le mecanisme Docker/OCI). On aligne ensuite les couches avec les
             instructions RUN/COPY/ADD de l'etape finale du Dockerfile par similarite de texte (LCS) :
               texte reconnu                      -> HIGH
               couches anterieures a la 1re reco. -> image de base (FROM), MEDIUM
               historique absent / non aligne     -> LOW
Aucune attribution incertaine n'est presentee comme une certitude.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Literal, Optional

from correlation.deduplicator import DeduplicatedFinding
from correlation.taxonomy import TOPICS
from correlation.trivy_json_adapter import ImageMetadata
from scanners.base import read_utf8_text
from scanners.dockerfile_parser import Instruction, parse_instructions

ConfidenceLevel = Literal["HIGH", "MEDIUM", "LOW"]
LAYER_CREATING_INSTRUCTIONS = {"FROM", "RUN", "COPY", "ADD"}
BUILD_LAYER_INSTRUCTIONS = {"RUN", "COPY", "ADD"}
MATCH_THRESHOLD = 0.6


@dataclass(frozen=True)
class DockerfileInstruction:
    """Instruction parsee d'un Dockerfile avec ses numeros de ligne et son rang de couche."""
    index: int
    layer_index: int
    creates_layer: bool
    instruction: str
    arguments: str
    start_line: int
    end_line: int
    raw_text: str
    stage_index: int = 0
    stage_name: Optional[str] = None


@dataclass
class CorrelatedFinding:
    """Constat enrichi : instruction, couche, confiance et remediation."""
    finding_id: str
    topic: str
    severity: str
    target: str
    start_line: Optional[int]
    end_line: Optional[int]
    instruction: str = ""
    instruction_summary: str = ""
    layer_index: Optional[int] = None
    creates_layer: Optional[bool] = None
    image_layer_id: str = ""
    confidence: ConfidenceLevel = "LOW"
    cve_ids: list = field(default_factory=list)
    scanners: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)
    messages: list = field(default_factory=list)
    remediation_hint: str = ""
    # --- ajouts
    fingerprint: str = ""            # stable meme si les lignes bougent (topic + texte de l'instruction)
    origin: str = "dockerfile"       # dockerfile | base_image | build_layer | image | unknown
    attribution_reason: str = ""
    stage_index: Optional[int] = None
    category: str = ""
    pkg_name: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    cwe_ids: list = field(default_factory=list)
    severity_by_scanner: dict = field(default_factory=dict)


REMEDIATION_HINTS: dict[str, str] = {t.id: t.hint for t in TOPICS.values()}
DEFAULT_HINT = "Corriger la configuration signalee puis relancer l'analyse statique."


# --------------------------------------------------------------------------- #
# Dockerfile
# --------------------------------------------------------------------------- #
def parse_dockerfile_text(content: str) -> list[DockerfileInstruction]:
    out: list[DockerfileInstruction] = []
    layer = 0
    for ins in parse_instructions(content):
        creates = ins.instruction in LAYER_CREATING_INSTRUCTIONS
        layer += 1 if creates else 0
        out.append(DockerfileInstruction(ins.index, layer, creates, ins.instruction, ins.arguments, ins.start_line,
                                         ins.end_line, ins.raw_text, ins.stage_index, ins.stage_name))
    return out


def parse_dockerfile_instructions(dockerfile_path: Path) -> list[DockerfileInstruction]:
    """Instructions logiques (continuations, heredocs, commentaires internes) avec lignes et rang de couche."""
    return parse_dockerfile_text(read_utf8_text(Path(dockerfile_path)))


def make_anchor_resolver(instructions: list[DockerfileInstruction]):
    """ligne -> ligne de debut de l'instruction qui la contient (pour dedupliquer un RUN multi-lignes)."""
    spans = [(i.start_line, i.end_line) for i in instructions]

    def resolve(line: int) -> int:
        for s, e in spans:
            if s <= line <= e:
                return s
        return line
    return resolve


def _find_matching_instruction(instructions, start_line, end_line):
    if not instructions:
        return None, "LOW"
    if start_line is not None:
        t_end = end_line if end_line is not None else start_line
        for inst in instructions:
            if not (t_end < inst.start_line or start_line > inst.end_line):
                return inst, "HIGH"
        prior = [i for i in instructions if i.start_line <= start_line]
        if prior:
            return prior[-1], "MEDIUM"
    return None, "LOW"


def _final_stage(instructions):
    if not instructions:
        return []
    last = max(i.stage_index for i in instructions)
    return [i for i in instructions if i.stage_index == last]


def _file_scope_anchor(topic: str, instructions):
    """Ancre logique d'un constat qui concerne tout le fichier (ex. 'pas de HEALTHCHECK')."""
    stage = _final_stage(instructions)
    if not stage:
        return None
    if topic == "root_user":
        users = [i for i in stage if i.instruction == "USER"]
        return users[-1] if users else stage[-1]
    if topic == "unpinned_latest_tag":
        return stage[0]
    return stage[-1]


def _norm_text(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _fingerprint(topic: str, instr_text: str, f: DeduplicatedFinding) -> str:
    key = f"{topic}|{_norm_text(instr_text)}|{f.cve_ids[0] if f.cve_ids else ''}|{f.pkg_name}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def _base_corr(f: DeduplicatedFinding, **kw) -> CorrelatedFinding:
    return CorrelatedFinding(
        finding_id=f.finding_id, topic=f.topic, severity=f.severity, target=f.target, start_line=f.start_line,
        end_line=f.end_line, cve_ids=list(f.cve_ids), scanners=list(f.scanners), rule_ids=list(f.rule_ids),
        messages=list(f.messages), category=f.category, pkg_name=f.pkg_name, installed_version=f.installed_version,
        fixed_version=f.fixed_version, cwe_ids=list(f.cwe_ids), severity_by_scanner=dict(f.severity_by_scanner), **kw)


def correlate_dockerfile_findings(findings: list[DeduplicatedFinding], dockerfile_path: Path,
                                  instructions: Optional[list[DockerfileInstruction]] = None) -> list[CorrelatedFinding]:
    """Associe chaque constat a l'instruction et a la couche logique, avec niveau de confiance."""
    instructions = instructions if instructions is not None else parse_dockerfile_instructions(dockerfile_path)
    out: list[CorrelatedFinding] = []
    for f in findings:
        info = TOPICS.get(f.topic)
        file_scope = bool(info and info.scope == "file" and instructions)
        if file_scope:
            # La plage fusionnee de plusieurs scanners couvre tout le fichier : elle ne prouve rien.
            # Ancre logique deduite du topic ; HIGH seulement si tous les scanners designent la meme ligne de l'ancre.
            matched = _file_scope_anchor(f.topic, instructions)
            exact = (f.start_line is not None and f.start_line == f.end_line
                     and matched.start_line <= f.start_line <= matched.end_line)
            conf = "HIGH" if exact else "MEDIUM"
            reason = ("tous les scanners designent cette instruction" if exact
                      else "constat de portee fichier : ancre logique deduite du topic")
        elif f.start_line is not None:
            matched, conf = _find_matching_instruction(instructions, f.start_line, f.end_line)
            reason = ("lignes du constat incluses dans l'instruction" if conf == "HIGH"
                      else "instruction precedant la ligne signalee" if matched else "")
        else:
            matched, conf, reason = None, "LOW", ""
        if matched is None and instructions:
            matched, conf, reason = instructions[-1], "MEDIUM", "constat sans ligne : derniere instruction du fichier"
        text = matched.raw_text if matched else f"Fichier complet ({len(instructions)} instructions)"
        c = _base_corr(f, instruction=matched.instruction if matched else "DOCKERFILE", instruction_summary=text,
                       layer_index=matched.layer_index if matched else None,
                       creates_layer=matched.creates_layer if matched else False, confidence=conf,
                       remediation_hint=REMEDIATION_HINTS.get(f.topic, DEFAULT_HINT), origin="dockerfile",
                       attribution_reason=reason, stage_index=matched.stage_index if matched else None)
        if file_scope and matched is not None:
            c.start_line, c.end_line = matched.start_line, matched.end_line
        c.fingerprint = _fingerprint(f.topic, text if matched else "file", f)
        out.append(c)
    return out


# --------------------------------------------------------------------------- #
# Image : historique <-> couches <-> instructions
# --------------------------------------------------------------------------- #
_VERBS = r"RUN|COPY|ADD|CMD|ENTRYPOINT|ENV|EXPOSE|WORKDIR|USER|LABEL|ARG|VOLUME|HEALTHCHECK|SHELL|STOPSIGNAL|ONBUILD|MAINTAINER"


def _clean_args(s: str) -> str:
    s = re.sub(r"^\|\d+\s+(?:[^\s=]+=\S*\s+)*", "", s.strip())            # prefixe '|2 ARG=1 ARG2=2'
    return re.sub(r"^/bin/sh -c\s+", "", s).strip()


def normalize_created_by(created_by: str) -> tuple[str, str]:
    """created_by (BuildKit ou ancien format #(nop)) -> (verbe, arguments)."""
    s = re.sub(r"\s*#\s*buildkit\s*$", "", (created_by or "").strip())
    nop = "#(nop)" in s
    s = re.sub(r"^/bin/sh -c\s+", "", re.sub(r"^\|\d+\s+(?:[^\s=]+=\S*\s+)*", "", s))
    s = re.sub(r"^#\(nop\)\s*", "", s)
    m = re.match(rf"^({_VERBS})\b\s*(.*)$", s, re.S)
    if m:
        return m.group(1), _clean_args(m.group(2))
    return ("OTHER" if nop else "RUN"), s.strip()


def _dest(text: str) -> str:
    t = text.strip()
    t = t.split(" in ")[-1] if " in " in t else (t.split()[-1] if t.split() else "")
    return t.rstrip("/") or "/"


def _canon(s: str) -> str:
    return re.sub(r"[\s\\'\"]+", " ", s.lower().replace("&&", " && ")).strip()


def text_similarity(verb: str, layer_text: str, inst: DockerfileInstruction) -> float:
    if verb != inst.instruction:
        return 0.0
    if verb in ("COPY", "ADD"):
        if _dest(layer_text) == _dest(inst.arguments) and _dest(layer_text) != "/":
            return 0.9
    return SequenceMatcher(None, _canon(layer_text), _canon(_clean_args(inst.arguments))).ratio()


@dataclass(frozen=True)
class LayerAttribution:
    diff_id: str
    layer_index: int                       # rang de la couche de fichiers (1 = la plus ancienne)
    created_by: str
    origin: str                            # base_image | build_layer | unknown
    instruction: str = ""
    instruction_text: str = ""
    instruction_index: Optional[int] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    stage_index: Optional[int] = None
    confidence: ConfidenceLevel = "LOW"
    reason: str = ""


def _lcs_pairs(layers, build_insts) -> dict[int, DockerfileInstruction]:
    n, m = len(layers), len(build_insts)
    ok = [[text_similarity(layers[i][0], layers[i][1], build_insts[j]) >= MATCH_THRESHOLD for j in range(m)]
          for i in range(n)]
    dp = [[0] * (m + 1) for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for j in range(m - 1, -1, -1):
            dp[i][j] = max(dp[i + 1][j], dp[i][j + 1], dp[i + 1][j + 1] + 1 if ok[i][j] else 0)
    pairs, i, j = {}, 0, 0
    while i < n and j < m:
        if ok[i][j] and dp[i][j] == dp[i + 1][j + 1] + 1:
            pairs[i] = build_insts[j]
            i += 1
            j += 1
        elif dp[i + 1][j] >= dp[i][j + 1]:
            i += 1
        else:
            j += 1
    return pairs


def attribute_image_layers(meta: ImageMetadata, instructions: Optional[list[DockerfileInstruction]] = None
                           ) -> dict[str, LayerAttribution]:
    """DiffID -> attribution (instruction du Dockerfile ou, a defaut, commande de l'historique) + confiance."""
    non_empty = [h for h in meta.history if not h.get("empty_layer")]
    aligned = bool(meta.diff_ids) and len(non_empty) == len(meta.diff_ids)
    layers = []                                            # [(verbe, texte)] par couche
    for i, _ in enumerate(meta.diff_ids):
        layers.append(normalize_created_by(non_empty[i]["created_by"]) if aligned else ("", ""))

    stage = _final_stage(instructions or [])
    build_insts = [i for i in stage if i.instruction in BUILD_LAYER_INSTRUCTIONS]
    from_inst = next((i for i in stage if i.instruction == "FROM"), None)
    matched = _lcs_pairs(layers, build_insts) if (aligned and build_insts) else {}
    first = min(matched) if matched else None

    out: dict[str, LayerAttribution] = {}
    for idx, diff in enumerate(meta.diff_ids):
        verb, text = layers[idx]
        raw = non_empty[idx]["created_by"] if aligned else ""
        common = dict(diff_id=diff, layer_index=idx + 1, created_by=raw)
        if not instructions:
            out[diff] = LayerAttribution(**common, origin="unknown", instruction=verb or "", instruction_text=_norm_text(text),
                                         confidence="HIGH" if aligned else "LOW",
                                         reason="historique de l'image" if aligned else "historique absent ou non aligne")
        elif idx in matched:
            ins = matched[idx]
            out[diff] = LayerAttribution(**common, origin="build_layer", instruction=ins.instruction,
                                         instruction_text=ins.raw_text, instruction_index=ins.index,
                                         start_line=ins.start_line, end_line=ins.end_line, stage_index=ins.stage_index,
                                         confidence="HIGH", reason="commande de l'historique = instruction du Dockerfile")
        elif from_inst and ((first is not None and idx < first) or (aligned and not build_insts)):
            out[diff] = LayerAttribution(**common, origin="base_image", instruction="FROM", instruction_text=from_inst.raw_text,
                                         instruction_index=from_inst.index, start_line=from_inst.start_line,
                                         end_line=from_inst.end_line, stage_index=from_inst.stage_index, confidence="MEDIUM",
                                         reason="couche anterieure a la premiere instruction reconnue : image de base")
        else:
            out[diff] = LayerAttribution(**common, origin="build_layer" if (first is not None and idx > (first or 0)) else "unknown",
                                         instruction=verb, instruction_text=_norm_text(text), confidence="LOW",
                                         reason="aucune instruction du Dockerfile ne correspond a cette couche"
                                         if aligned else "historique absent ou non aligne")
    return out


def _image_hint(f: DeduplicatedFinding, att: Optional[LayerAttribution]) -> str:
    base = REMEDIATION_HINTS.get(f.topic, DEFAULT_HINT)
    if att and f.topic == "secret_in_image" and att.instruction_text:
        return (f"Secret introduit par `{att.instruction_text[:120]}` : le retirer, le REVOQUER/renouveler, puis "
                "reconstruire (un secret supprime reste lisible dans les couches precedentes).")
    if not att or f.topic != "cve_vulnerability":
        return base
    fix = f" Version corrigee : {f.fixed_version}." if f.fixed_version else " Aucun correctif publie : evaluer un contournement."
    if att.origin == "base_image":
        return (f"Vulnerabilite portee par l'image de base ({att.instruction_text}) : passer a une version corrigee de l'image "
                f"(verifier compatibilite et digest).{fix}")
    if att.origin == "build_layer" and att.instruction_text:
        return f"Introduite par l'instruction `{att.instruction_text[:120]}` : mettre a jour/epingler le paquet.{fix}"
    return base + fix


def correlate_image_findings(findings: list[DeduplicatedFinding], meta: ImageMetadata,
                             instructions: Optional[list[DockerfileInstruction]] = None) -> list[CorrelatedFinding]:
    """CVE/secrets d'une image -> couche -> instruction du Dockerfile (si fourni), avec confiance."""
    attributions = attribute_image_layers(meta, instructions)
    out: list[CorrelatedFinding] = []
    for f in findings:
        att = attributions.get(f.layer_diff_id) if f.layer_diff_id else None
        if att is None:
            c = _base_corr(f, instruction="IMAGE", instruction_summary=f.layer_created_by or f.target, confidence="LOW",
                           remediation_hint=_image_hint(f, None), origin="unknown",
                           attribution_reason="couche non indiquee par le scanner ou absente des metadonnees")
            c.fingerprint = _fingerprint(f.topic, f.layer_created_by or "image", f)
        else:
            c = _base_corr(f, instruction=att.instruction or "IMAGE",
                           instruction_summary=att.instruction_text or att.created_by, layer_index=att.layer_index,
                           creates_layer=True, image_layer_id=att.diff_id, confidence=att.confidence,
                           remediation_hint=_image_hint(f, att),
                           origin="base_image" if att.origin == "base_image" else
                           "build_layer" if att.origin == "build_layer" else "image",
                           attribution_reason=att.reason, stage_index=att.stage_index)
            if att.start_line is not None:
                c.start_line, c.end_line = att.start_line, att.end_line
            c.fingerprint = _fingerprint(f.topic, att.instruction_text or att.created_by, f)
        out.append(c)
    return out


def parse_docker_history_json(history_json_text: str) -> list[dict[str, Any]]:
    """Parse `docker history --no-trunc --format json` (secours si le JSON Trivy n'a pas d'historique)."""
    layers: list[dict[str, Any]] = []
    for line in (history_json_text or "").splitlines():
        try:
            obj = json.loads(line.strip())
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            layers.append(obj)
    layers.reverse()
    for idx, layer in enumerate(layers, start=1):
        layer["layer_index"] = idx
        layer["parsed_instruction"] = " ".join(normalize_created_by(str(layer.get("CreatedBy", "")))).strip()
    return layers
