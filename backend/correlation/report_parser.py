# correlation/report_parser.py
"""Point d'entree unique : SARIF (hadolint, checkov, trivy config, dockle, kics) ou JSON Trivy (image)."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from correlation.sarif_adapter import NormalizedFinding, SarifParseError, parse_sarif_file
from correlation.trivy_json_adapter import ImageMetadata, parse_trivy_json_file


@dataclass
class ParsedReport:
    findings: list = field(default_factory=list)
    image_meta: Optional[ImageMetadata] = None


def parse_report(path: Path, target: str) -> ParsedReport:
    """Leve SarifParseError si le rapport est illisible (jamais de resultat vide silencieux)."""
    path = Path(path)
    if path.suffix.lower() == ".sarif":
        return ParsedReport(parse_sarif_file(path, target))
    findings, meta = parse_trivy_json_file(path, target)
    return ParsedReport(findings, meta)
