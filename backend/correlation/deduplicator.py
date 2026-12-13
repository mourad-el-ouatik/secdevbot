# correlation/deduplicator.py
"""
Deduplication inter-scanners, deterministe, avec identifiants STABLES.

Cle de regroupement = (cible, topic, ancre) :
  * CVE            : ancre = (CVE, paquet, version installee)  -> une meme CVE sur deux paquets reste distincte ;
  * topic 'file'   : ancre = fichier entier (root_user, missing_healthcheck...) -> Hadolint, Checkov et Trivy
                     fusionnent meme s'ils pointent des lignes differentes ;
  * topic 'line'   : ancre = instruction (via anchor_resolver : toutes les lignes d'un RUN multi-lignes comptent
                     pour une seule ancre).
Le finding_id = hash de la cle : identique d'une execution a l'autre (indispensable au rapport avant/apres).
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Callable, Optional

from correlation.sarif_adapter import NormalizedFinding
from correlation.taxonomy import TOPICS, topic_for

SEVERITY_RANK: dict[str, int] = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


@dataclass
class DeduplicatedFinding:
    finding_id: str
    topic: str
    severity: str
    target: str
    artifact_uri: str
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    scanners: list = field(default_factory=list)
    rule_ids: list = field(default_factory=list)
    messages: list = field(default_factory=list)
    help_uris: list = field(default_factory=list)
    cve_ids: list = field(default_factory=list)
    occurrences: int = 1
    # --- ajouts
    category: str = ""
    severity_by_scanner: dict = field(default_factory=dict)
    pkg_name: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    cwe_ids: list = field(default_factory=list)
    layer_diff_id: str = ""
    layer_created_by: str = ""
    resource: str = ""
    snippet: str = ""


def _resolve_topic(finding: NormalizedFinding) -> str:
    """Topic d'un constat (celui deja calcule par l'adaptateur, sinon recalcule)."""
    return finding.topic or topic_for(finding.scanner, finding.rule_id, finding.rule_name, finding.message,
                                      finding.cve_ids)


def _max_severity(sev_a: str, sev_b: str) -> str:
    a, b = (sev_a or "").upper(), (sev_b or "").upper()
    return a if SEVERITY_RANK.get(a, 0) >= SEVERITY_RANK.get(b, 0) else b


def _norm_target(f: NormalizedFinding) -> str:
    return os.path.normcase((f.target or f.artifact_uri or "").strip())


def _build_group_key(f: NormalizedFinding, topic: str,
                     resolver: Optional[Callable[[int], int]] = None) -> tuple:
    target = _norm_target(f)
    if topic == "cve_vulnerability":
        return (target, topic, ("cve", f.cve_ids[0] if f.cve_ids else f.rule_id, f.pkg_name, f.installed_version))
    if topic == "secret_in_image":
        return (target, topic, ("secret", f.artifact_uri, f.start_line, f.rule_id))
    info = TOPICS.get(topic)
    if info and info.scope == "file":
        return (target, topic, ("file",))
    line = f.start_line
    if line is not None and resolver is not None:
        line = resolver(line)
    return (target, topic, ("line", line))


def _stable_id(key: tuple) -> str:
    return "F-" + hashlib.sha1(repr(key).encode("utf-8")).hexdigest()[:10]


def deduplicate_findings(findings: list[NormalizedFinding],
                         anchor_resolver: Optional[Callable[[int], int]] = None) -> list[DeduplicatedFinding]:
    """anchor_resolver : ligne -> ligne de debut de l'instruction qui la contient (Dockerfile)."""
    grouped: dict[tuple, DeduplicatedFinding] = {}
    for f in findings:
        topic = _resolve_topic(f)
        key = _build_group_key(f, topic, anchor_resolver)
        sev = (f.severity or "INFO").upper()
        item = grouped.get(key)
        if item is None:
            fid, n = _stable_id(key), 1
            while any(g.finding_id == fid for g in grouped.values()):      # collision (quasi impossible)
                n += 1
                fid = _stable_id(key + (n,))
            item = grouped[key] = DeduplicatedFinding(
                finding_id=fid, topic=topic, severity=sev, target=f.target, artifact_uri=f.artifact_uri,
                start_line=f.start_line, end_line=f.end_line, category=f.category or
                (TOPICS[topic].category if topic in TOPICS else ""), pkg_name=f.pkg_name,
                installed_version=f.installed_version, fixed_version=f.fixed_version, resource=f.resource,
                layer_diff_id=f.layer_diff_id, layer_created_by=f.layer_created_by, snippet=f.snippet)
            item.occurrences = 0
        item.occurrences += 1
        item.severity = _max_severity(item.severity, sev)
        if f.scanner:
            item.severity_by_scanner[f.scanner] = _max_severity(item.severity_by_scanner.get(f.scanner, "INFO"), sev)
        if f.start_line is not None and (item.start_line is None or f.start_line < item.start_line):
            item.start_line = f.start_line
        if f.end_line is not None and (item.end_line is None or f.end_line > item.end_line):
            item.end_line = f.end_line
        for lst, val in ((item.scanners, f.scanner), (item.rule_ids, f.rule_id), (item.messages, f.message),
                         (item.help_uris, f.help_uri)):
            if val and val not in lst:
                lst.append(val)
        for lst, vals in ((item.cve_ids, f.cve_ids), (item.cwe_ids, f.cwe_ids)):
            for v in vals:
                if v not in lst:
                    lst.append(v)
        item.fixed_version = item.fixed_version or f.fixed_version
        item.layer_diff_id = item.layer_diff_id or f.layer_diff_id
        item.layer_created_by = item.layer_created_by or f.layer_created_by
        item.snippet = item.snippet or f.snippet
        item.resource = item.resource or f.resource

    out = list(grouped.values())
    out.sort(key=lambda x: (-SEVERITY_RANK.get(x.severity, 0), x.target, x.start_line if x.start_line is not None
                            else 10 ** 9, x.finding_id))
    return out


def summarize_findings(findings: list[DeduplicatedFinding]) -> dict:
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    by_scanner: dict[str, int] = {}
    by_topic: dict[str, int] = {}
    for item in findings:
        by_severity[item.severity.upper()] = by_severity.get(item.severity.upper(), 0) + 1
        by_topic[item.topic] = by_topic.get(item.topic, 0) + 1
        for sc in item.scanners:
            by_scanner[sc] = by_scanner.get(sc, 0) + 1
    return {"total_deduplicated": len(findings), "total_raw_occurrences": sum(x.occurrences for x in findings),
            "by_severity": by_severity, "by_scanner": by_scanner, "by_topic": by_topic,
            "multi_scanner_findings": sum(1 for x in findings if len(x.scanners) >= 2),
            "fixable_vulnerabilities": sum(1 for x in findings if x.topic == "cve_vulnerability" and x.fixed_version)}
