# correlation/sarif_adapter.py
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import unquote, urlparse

from correlation.taxonomy import TOPICS, topic_for
from scanners.base import read_utf8_text

CVE_RE = re.compile(r"(CVE-\d{4}-\d{4,7})", re.IGNORECASE)
CWE_RE = re.compile(r"CWE[-_ ]?(\d+)", re.IGNORECASE)
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
# Scanners dont le SARIF n'a pas de severite exploitable : Checkov met 'error' partout (tout serait HIGH)
NO_NATIVE_SEVERITY = {"checkov"}


class SarifParseError(ValueError):
    """Rapport SARIF illisible ou invalide (a ne JAMAIS confondre avec 'aucun constat')."""


@dataclass(frozen=True)
class NormalizedFinding:
    """Constat de securite normalise (SARIF 2.1.0 ou JSON Trivy). Les 14 premiers champs sont inchanges."""
    scanner: str
    rule_id: str
    rule_name: str
    severity: str                       # CRITICAL | HIGH | MEDIUM | LOW | INFO
    sarif_level: str                    # error | warning | note | none
    message: str
    target: str
    artifact_uri: str
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    snippet: str = ""
    help_uri: str = ""
    cve_ids: list = field(default_factory=list)
    raw_properties: dict = field(default_factory=dict)
    # --- ajouts (tous optionnels)
    topic: str = ""
    category: str = ""
    pkg_name: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    cwe_ids: list = field(default_factory=list)
    layer_diff_id: str = ""
    layer_created_by: str = ""
    resource: str = ""


def _extract_cves(*texts: str) -> list[str]:
    found = set()
    for text in texts:
        if text:
            found.update(m.upper() for m in CVE_RE.findall(text))
    return sorted(found)


def _extract_cwes(*blobs: Any) -> list[str]:
    found = set()
    for b in blobs:
        found.update(f"CWE-{n}" for n in CWE_RE.findall(b if isinstance(b, str) else json.dumps(b, default=str)))
    return sorted(found, key=lambda x: int(x.split("-")[1]))


def _native_severity(rule_props: dict, result_props: dict) -> Optional[str]:
    """Severite explicite : tag (CRITICAL/HIGH/...) puis security-severity (CVSS)."""
    props = {**(rule_props or {}), **(result_props or {})}
    tags = props.get("tags")
    tag_set = ({str(t).upper() for t in tags} if isinstance(tags, list)
               else set(re.findall(r"[A-Z]+", tags.upper())) if isinstance(tags, str) else set())
    for sev in SEVERITIES:
        if sev in tag_set:
            return sev
    try:
        score = float(str(props.get("security-severity")).strip())
        return "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW" if score > 0 else None
    except (TypeError, ValueError):
        return None


def _map_severity(sarif_level: str, rule_props: Optional[dict] = None, result_props: Optional[dict] = None,
                  scanner: str = "", topic: str = "") -> str:
    """Severite unifiee : native > (scanner sans severite : reference du topic) > niveau SARIF. Secrets : plancher HIGH."""
    native = _native_severity(rule_props or {}, result_props or {})
    info = TOPICS.get(topic)
    if native:
        sev = native
    elif scanner in NO_NATIVE_SEVERITY:
        sev = info.severity if info else "MEDIUM"
    else:
        sev = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW"}.get((sarif_level or "").strip().lower(), "INFO")
    if info and info.category == "secrets" and sev in ("INFO", "LOW", "MEDIUM"):
        sev = "HIGH"
    return sev


def _index_rules(driver: dict) -> tuple[dict, list]:
    by_id: dict = {}
    by_index: list = []
    for rule in driver.get("rules") or []:
        if isinstance(rule, dict):
            by_index.append(rule)
            if isinstance(rule.get("id"), str) and rule["id"]:
                by_id[rule["id"]] = rule
    return by_id, by_index


def _resolve_uri(uri: str, uri_base_id: Optional[str], run_obj: dict) -> str:
    """URI SARIF -> chemin (file://, uriBaseId, Windows/Unix)."""
    if uri.lower().startswith("file:"):
        path = unquote(urlparse(uri).path)
        return path[1:] if re.match(r"^/[A-Za-z]:", path) else path
    if not uri_base_id:
        return uri
    base = (run_obj.get("originalUriBaseIds") or {}).get(uri_base_id)
    if not isinstance(base, dict) or not isinstance(base.get("uri"), str):
        return uri
    base_path = unquote(urlparse(base["uri"]).path)
    if re.match(r"^/[A-Za-z]:", base_path):
        base_path = base_path[1:]
    return uri if Path(uri).is_absolute() else str((Path(base_path) / uri).resolve())


def _extract_location(result_obj: dict, run_obj: dict, fallback_target: str) -> tuple[str, Optional[int], Optional[int], str]:
    uri, start, end, snippet = fallback_target, None, None, ""
    locs = result_obj.get("locations")
    first = locs[0] if isinstance(locs, list) and locs and isinstance(locs[0], dict) else {}
    phys = first.get("physicalLocation") if isinstance(first.get("physicalLocation"), dict) else {}
    art = phys.get("artifactLocation")
    if isinstance(art, dict) and isinstance(art.get("uri"), str) and art["uri"].strip():
        uri = _resolve_uri(art["uri"].strip(), art.get("uriBaseId"), run_obj)
    region = phys.get("region")
    if isinstance(region, dict):
        sl, el = region.get("startLine"), region.get("endLine")
        start = sl if isinstance(sl, int) else None
        end = el if isinstance(el, int) else start
        snip = region.get("snippet")
        if isinstance(snip, dict) and isinstance(snip.get("text"), str):
            snippet = snip["text"].lstrip("\ufeff").strip()
    return uri, start, end, snippet


_PKG_RE = re.compile(r"Package:\s*(\S+)", re.I)
_INST_RE = re.compile(r"Installed Version:\s*(\S+)", re.I)
_FIX_RE = re.compile(r"Fixed Version:\s*(\S+)", re.I)


def parse_sarif_text(raw: str, target: str) -> list[NormalizedFinding]:
    if not raw.strip():
        raise SarifParseError("Rapport SARIF vide")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SarifParseError(f"JSON invalide : {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list):
        raise SarifParseError("Structure SARIF inattendue (cle 'runs' absente)")

    findings: list[NormalizedFinding] = []
    for run in data["runs"]:
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver")) or {}
        scanner = str(driver.get("name") or "unknown").strip().lower()
        by_id, by_idx = _index_rules(driver)
        for res in run.get("results") or []:
            if not isinstance(res, dict) or res.get("suppressions") or res.get("kind") in ("pass", "notApplicable"):
                continue
            rule_id = str(res.get("ruleId") or "UNKNOWN_RULE").strip()
            rule = by_id.get(rule_id)
            if rule is None and isinstance(res.get("ruleIndex"), int) and 0 <= res["ruleIndex"] < len(by_idx):
                rule = by_idx[res["ruleIndex"]]
            rule = rule if isinstance(rule, dict) else {}
            rule_name = str(rule.get("name") or (rule.get("shortDescription") or {}).get("text") or rule_id).strip()
            level = str(res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning").strip()
            rprops = rule.get("properties") if isinstance(rule.get("properties"), dict) else {}
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
            message = str((res.get("message") or {}).get("text") or rule_name).strip()
            cves = _extract_cves(rule_id, rule_name, message, json.dumps(props, default=str))
            topic = topic_for(scanner, rule_id, rule_name, message, cves)
            uri, start, end, snippet = _extract_location(res, run, target)
            logical = ((res.get("locations") or [{}])[0].get("logicalLocations") or [{}])[0]
            help_text = ((rule.get("help") or {}).get("text") or "")
            pkg = _PKG_RE.search(message)
            inst = _INST_RE.search(message)
            fix = _FIX_RE.search(message)
            info = TOPICS.get(topic)
            findings.append(NormalizedFinding(
                scanner=scanner, rule_id=rule_id, rule_name=rule_name,
                severity=_map_severity(level, rprops, props, scanner, topic), sarif_level=level, message=message,
                target=target, artifact_uri=uri, start_line=start, end_line=end, snippet=snippet,
                help_uri=str(res.get("helpUri") or rule.get("helpUri") or "").strip(), cve_ids=cves,
                raw_properties={**rprops, **props}, topic=topic, category=info.category if info else "",
                pkg_name=pkg.group(1) if pkg else "", installed_version=inst.group(1) if inst else "",
                fixed_version=(fix.group(1) if fix and fix.group(1).lower() not in ("none", "n/a") else ""),
                cwe_ids=_extract_cwes(rprops.get("tags", []), props.get("cwe", ""), rprops.get("cwe", "")),
                resource=str(logical.get("fullyQualifiedName") or logical.get("name")
                             or (re.search(r"Resource:\s*(\S+)", help_text) or [None, ""])[1] or "")))
    return findings


def parse_sarif_file(sarif_path: Path, target: str) -> list[NormalizedFinding]:
    """Parse un SARIF 2.1.0. Leve SarifParseError si le rapport est invalide (au lieu de renvoyer [] silencieusement)."""
    return parse_sarif_text(read_utf8_text(Path(sarif_path)), target)
