# correlation/trivy_json_adapter.py
"""
Rapport JSON `trivy image` -> NormalizedFinding + metadonnees d'image (couches, historique).
Le JSON (et non le SARIF) porte Layer.DiffID par constat, FixedVersion, CWE et l'historique : indispensables a la
correlation CVE -> couche -> instruction Dockerfile. Schema verifie avec Trivy 0.77 (secrets) ; vulnerabilites : schema documente.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from correlation.sarif_adapter import NormalizedFinding, SarifParseError
from correlation.taxonomy import TOPICS, topic_for
from scanners.base import read_utf8_text

_SEV = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}


@dataclass
class ImageMetadata:
    image_id: str = ""
    repo_tags: list = field(default_factory=list)
    diff_ids: list = field(default_factory=list)          # couches de fichiers, de la plus ancienne a la plus recente
    history: list = field(default_factory=list)           # [{created_by, empty_layer, created, comment}]
    os_family: str = ""
    os_name: str = ""


def _sev(value: Any) -> str:
    return _SEV.get(str(value or "").upper(), "INFO")


def parse_trivy_json_text(raw: str, target: str) -> tuple[list[NormalizedFinding], ImageMetadata]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SarifParseError(f"JSON Trivy invalide : {exc}") from exc
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise SarifParseError("Ce n'est pas un rapport JSON Trivy")
    m = data.get("Metadata") or {}
    ic = m.get("ImageConfig") or {}
    meta = ImageMetadata(
        image_id=str(m.get("ImageID") or ""), repo_tags=list(m.get("RepoTags") or []),
        diff_ids=list(m.get("DiffIDs") or (ic.get("rootfs") or {}).get("diff_ids") or []),
        history=[{"created_by": str(h.get("created_by") or ""), "empty_layer": bool(h.get("empty_layer")),
                  "created": h.get("created", ""), "comment": h.get("comment", "")}
                 for h in (ic.get("history") or []) if isinstance(h, dict)],
        os_family=str((m.get("OS") or {}).get("Family") or ""), os_name=str((m.get("OS") or {}).get("Name") or ""))

    out: list[NormalizedFinding] = []
    for res in data.get("Results") or []:
        rtarget = str(res.get("Target") or target)
        rtype, rclass = str(res.get("Type") or ""), str(res.get("Class") or "")
        for v in res.get("Vulnerabilities") or []:
            layer = v.get("Layer") or {}
            cve = str(v.get("VulnerabilityID") or "")
            pkg, inst, fixed = (str(v.get(k) or "") for k in ("PkgName", "InstalledVersion", "FixedVersion"))
            title = str(v.get("Title") or cve)
            msg = f"{pkg} {inst} : {title}" + (f" (corrige en {fixed})" if fixed else " (aucun correctif publie)")
            out.append(NormalizedFinding(
                "trivy", cve, title[:120], _sev(v.get("Severity")), "error", msg, target, rtarget,
                help_uri=str(v.get("PrimaryURL") or ""), cve_ids=[cve.upper()] if cve.upper().startswith("CVE-") else [cve],
                raw_properties={"status": v.get("Status", ""), "pkg_path": v.get("PkgPath", ""), "type": rtype,
                                "class": rclass, "description": str(v.get("Description") or "")[:600]},
                topic="cve_vulnerability", category="vulnerability", pkg_name=pkg, installed_version=inst,
                fixed_version=fixed, cwe_ids=list(v.get("CweIDs") or []), layer_diff_id=str(layer.get("DiffID") or ""),
                layer_created_by=str(layer.get("CreatedBy") or "")))
        for s in res.get("Secrets") or []:
            layer = s.get("Layer") or {}
            out.append(NormalizedFinding(
                "trivy", str(s.get("RuleID") or "secret"), str(s.get("Title") or "Secret"), _sev(s.get("Severity")),
                "error", f"{s.get('Title') or 'Secret'} detecte dans {rtarget} (valeur masquee)", target, rtarget,
                start_line=s.get("StartLine"), end_line=s.get("EndLine"), topic="secret_in_image", category="secrets",
                cwe_ids=["CWE-798"], layer_diff_id=str(layer.get("DiffID") or ""),
                layer_created_by=str(layer.get("CreatedBy") or "")))
        for mc in res.get("Misconfigurations") or []:
            rid = str(mc.get("ID") or "")
            cause = mc.get("CauseMetadata") or {}
            topic = topic_for("trivy", rid, str(mc.get("Title") or ""), str(mc.get("Message") or ""))
            out.append(NormalizedFinding(
                "trivy", rid, str(mc.get("Title") or rid), _sev(mc.get("Severity")), "error",
                str(mc.get("Message") or mc.get("Title") or ""), target, rtarget, start_line=cause.get("StartLine"),
                end_line=cause.get("EndLine"), help_uri=str(mc.get("PrimaryURL") or ""), topic=topic,
                category=TOPICS[topic].category if topic in TOPICS else ""))
    return out, meta


def parse_trivy_json_file(path: Path, target: str) -> tuple[list[NormalizedFinding], ImageMetadata]:
    return parse_trivy_json_text(read_utf8_text(Path(path)), target)
