# correlation/sarif_writer.py
"""Export SARIF 2.1.0 unifie des constats correles (format d'echange de reference du projet)."""
from __future__ import annotations

from typing import Iterable

from correlation.layer_mapper import CorrelatedFinding

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}


def correlated_to_sarif(findings: Iterable[CorrelatedFinding], tool_version: str = "1.0.0") -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rule_id = f.cve_ids[0] if f.topic == "cve_vulnerability" and f.cve_ids else f.topic
        rules.setdefault(rule_id, {"id": rule_id, "name": rule_id,
                                   "shortDescription": {"text": (f.messages[0] if f.messages else rule_id)[:200]},
                                   "help": {"text": f.remediation_hint},
                                   "properties": {"category": f.category, "tags": list(f.cwe_ids)}})
        loc: dict = {"physicalLocation": {"artifactLocation": {"uri": f.target.replace("\\", "/")}}}
        if f.start_line:
            loc["physicalLocation"]["region"] = {"startLine": f.start_line, "endLine": f.end_line or f.start_line}
        results.append({
            "ruleId": rule_id, "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": (f.messages[0] if f.messages else rule_id)},
            "locations": [loc],
            "partialFingerprints": {"secdevbot/v1": f.fingerprint or f.finding_id},
            "properties": {"finding_id": f.finding_id, "severity": f.severity, "confidence": f.confidence,
                           "instruction": f.instruction, "instruction_summary": f.instruction_summary[:300],
                           "layer_index": f.layer_index, "image_layer_id": f.image_layer_id, "origin": f.origin,
                           "attribution_reason": f.attribution_reason, "scanners": f.scanners, "rule_ids": f.rule_ids,
                           "pkg_name": f.pkg_name, "installed_version": f.installed_version,
                           "fixed_version": f.fixed_version, "remediation_hint": f.remediation_hint}})
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "SecDevBot", "version": tool_version, "rules": list(rules.values())}},
                      "results": results}]}
