# orchestrator.py
"""
Orchestrateur SecDevBot : detection -> scanners en parallele -> parsing -> deduplication -> correlation -> rapports.

    python orchestrator.py <projet|Dockerfile|compose|image> [--out DIR] [--fail-on HIGH] [--strict]
    python orchestrator.py nginx:1.25 --map-image nginx:1.25=./Dockerfile

Codes de sortie : 0 ok | 1 constat >= --fail-on | 2 rien a analyser / aucun scanner n'a fonctionne
                  3 --strict et lacunes de couverture (scanner absent, en echec ou en timeout).
"""
from __future__ import annotations

import sys
from pathlib import Path

# --- garde-fou sys.path : execution directe possible depuis pipeline/ ou la racine du projet
_current_file = Path(__file__).resolve()
for _root in (_current_file.parent, _current_file.parent.parent):
    if (_root / "scanners").is_dir() and (_root / "correlation").is_dir():
        if str(_root) not in sys.path:
            sys.path.insert(0, str(_root))
        break

import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Optional

from correlation.deduplicator import (SEVERITY_RANK, DeduplicatedFinding, deduplicate_findings, summarize_findings)
from correlation.layer_mapper import (CorrelatedFinding, correlate_dockerfile_findings, correlate_image_findings,
                                      make_anchor_resolver, parse_dockerfile_instructions)
from correlation.report_parser import parse_report
from correlation.sarif_adapter import NormalizedFinding, SarifParseError
from correlation.sarif_writer import correlated_to_sarif
from correlation.trivy_json_adapter import ImageMetadata
from scanners.base import ScannerExecutionResult, to_jsonable, write_utf8_no_bom
from scanners.checkov_runner import scan_with_checkov
from scanners.detector import DetectedArtifact, detect_artifacts, parse_image_ref
from scanners.dockle_runner import scan_image_with_dockle
from scanners.hadolint_runner import scan_dockerfile_with_hadolint
from scanners.kics_runner import scan_with_kics
from scanners.trivy_runner import scan_with_trivy

RUNNERS: dict[str, Callable[..., ScannerExecutionResult]] = {
    "hadolint": scan_dockerfile_with_hadolint, "checkov": scan_with_checkov, "trivy": scan_with_trivy,
    "dockle": scan_image_with_dockle, "kics": scan_with_kics,
}
GAP_STATUSES = {"not_installed", "skipped", "unsupported", "timeout", "error", "no_output", "parse_error"}


@dataclass
class ArtifactReport:
    """Rapport pour un seul artefact (un Dockerfile, un Compose, une image)."""
    target: str
    artifact_type: str
    is_path: bool
    executions: list = field(default_factory=list)
    raw_findings: list = field(default_factory=list)
    deduplicated_findings: list = field(default_factory=list)
    correlated_findings: list = field(default_factory=list)
    # --- ajouts
    rel_path: str = ""
    used_by: list = field(default_factory=list)
    coverage_gaps: list = field(default_factory=list)
    image_metadata: Optional[ImageMetadata] = None
    mapped_dockerfile: str = ""
    warnings: list = field(default_factory=list)


@dataclass
class ProjectReport:
    """Rapport global pour un projet (un ou plusieurs artefacts)."""
    project_target: str
    workdir: str
    artifacts: list = field(default_factory=list)
    global_summary: dict = field(default_factory=dict)
    generated_at: str = ""


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def _run_single_scanner(scanner_name: str, artifact: DetectedArtifact, workdir: Path, timeout_s: int) -> ScannerExecutionResult:
    """Execute le runner d'un scanner. Ne leve jamais : toute exception devient un statut 'error'."""
    artifact_hash = hashlib.sha1(artifact.target.encode("utf-8")).hexdigest()[:8]
    tool_dir = workdir / artifact_hash / scanner_name
    runner = RUNNERS.get(scanner_name)
    if runner is None:
        return ScannerExecutionResult(scanner_name, artifact.target, artifact.artifact_type, "skipped",
                                      error=f"Scanner inconnu : {scanner_name}")
    try:
        return runner(artifact, tool_dir, timeout_s=timeout_s)
    except Exception as exc:  # noqa: BLE001 - un scanner ne doit jamais faire tomber le pipeline
        return ScannerExecutionResult(scanner_name, artifact.target, artifact.artifact_type, "error",
                                      error=f"Exception interne : {type(exc).__name__}: {exc}")


def _collect(artifact: DetectedArtifact, executions: list[ScannerExecutionResult]):
    """Parse les rapports. Un rapport illisible bascule le scanner en 'parse_error' (pas de vide silencieux)."""
    raw: list[NormalizedFinding] = []
    meta: Optional[ImageMetadata] = None
    for ex in executions:
        if ex.status != "ok":
            continue
        for rep in ex.report_files:
            try:
                parsed = parse_report(rep, artifact.target)
            except (SarifParseError, OSError) as exc:
                ex.status, ex.error = "parse_error", f"{rep.name} : {exc}"
                break
            raw.extend(parsed.findings)
            meta = meta or parsed.image_meta
    return raw, meta


def _fallback_correlation(dedup: list[DeduplicatedFinding], artifact: DetectedArtifact) -> list[CorrelatedFinding]:
    from correlation.layer_mapper import DEFAULT_HINT, REMEDIATION_HINTS, _base_corr, _fingerprint
    out = []
    for d in dedup:
        c = _base_corr(d, instruction=artifact.artifact_type.upper(), instruction_summary=d.snippet or d.resource or artifact.target,
                       confidence="LOW", remediation_hint=REMEDIATION_HINTS.get(d.topic, DEFAULT_HINT),
                       origin="unknown", attribution_reason="pas d'attribution a une instruction pour ce type d'artefact")
        c.fingerprint = _fingerprint(d.topic, d.resource or "file", d)
        out.append(c)
    return out


def _dockerfile_for_image(artifact: DetectedArtifact, explicit: dict, built: dict) -> Optional[str]:
    ref = parse_image_ref(artifact.target)
    keys = {artifact.target} | ({ref.canonical} if ref else set())
    for table in (explicit, built):
        for k, v in table.items():
            kref = parse_image_ref(k)
            if k in keys or (kref and kref.canonical in keys):
                return v
    return None


def run_artifact_pipeline(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180, max_workers: int = 3,
                          scanners: Optional[Iterable[str]] = None, executions: Optional[list] = None,
                          dockerfile_for_image: Optional[str] = None) -> ArtifactReport:
    """Chaine complete pour UN artefact (executions deja calculees si fournies par le pool global)."""
    selected = tuple(scanners if scanners is not None else artifact.scanners)
    if executions is None:
        executions = []
        if selected:
            with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(selected)))) as pool:
                futs = [pool.submit(_run_single_scanner, n, artifact, workdir, timeout_s) for n in selected]
                executions = [f.result() for f in as_completed(futs)]
    order = {n: i for i, n in enumerate(selected)}
    executions.sort(key=lambda r: order.get(r.scanner, 999))

    raw, meta = _collect(artifact, executions)
    report = ArtifactReport(artifact.target, artifact.artifact_type, artifact.is_path, executions=executions,
                            raw_findings=raw, rel_path=artifact.rel_path, used_by=list(artifact.used_by),
                            image_metadata=meta, warnings=list(artifact.warnings))
    instrs = None
    df_path = artifact.target if (artifact.artifact_type == "dockerfile" and artifact.is_path) else dockerfile_for_image
    if df_path and Path(df_path).is_file():
        instrs = parse_dockerfile_instructions(Path(df_path))
        report.mapped_dockerfile = str(df_path)
    resolver = make_anchor_resolver(instrs) if (instrs and artifact.artifact_type == "dockerfile") else None
    report.deduplicated_findings = dedup = deduplicate_findings(raw, anchor_resolver=resolver)

    if artifact.artifact_type == "dockerfile" and instrs is not None:
        report.correlated_findings = correlate_dockerfile_findings(dedup, Path(df_path), instrs)
    elif artifact.artifact_type == "image" and meta is not None:
        report.correlated_findings = correlate_image_findings(dedup, meta, instrs)
    else:
        report.correlated_findings = _fallback_correlation(dedup, artifact)

    for ex in executions:                                  # lacunes de couverture (jamais passees sous silence)
        if ex.status in GAP_STATUSES:
            report.coverage_gaps.append({"scanner": ex.scanner, "status": ex.status, "reason": ex.error})
    for name in artifact.unavailable_scanners:
        report.coverage_gaps.append({"scanner": name, "status": "not_installed", "reason": "scanner indisponible"})
    return report


def run_analysis_pipeline(target: str, workdir: Path, *, timeout_s: int = 180, max_workers: int = 4,
                          save_report: bool = True, only: Iterable[str] = (), skip: Iterable[str] = (),
                          image_dockerfiles: Optional[dict] = None, assume_image: bool = False) -> ProjectReport:
    """Point d'entree global : detecte TOUS les artefacts, execute tous les (artefact x scanner) en parallele."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    artifacts = detect_artifacts(target, assume_image=assume_image)
    project = ProjectReport(str(target), str(workdir.resolve()), generated_at=datetime.now(timezone.utc).isoformat())
    if not artifacts:
        _log(f"[INFO] Aucun artefact Docker detecte pour la cible : {target}")
        return project

    only_set, skip_set = set(only), set(skip)
    plan = {i: tuple(s for s in a.scanners if (not only_set or s in only_set) and s not in skip_set)
            for i, a in enumerate(artifacts)}
    results: dict[int, list[ScannerExecutionResult]] = {i: [] for i in plan}
    total = sum(len(v) for v in plan.values())
    _log(f"[INFO] {len(artifacts)} artefact(s), {total} analyse(s), {max_workers} worker(s)")
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futs = {pool.submit(_run_single_scanner, s, artifacts[i], workdir, timeout_s): (i, s)
                for i, scanners in plan.items() for s in scanners}
        for fut in as_completed(futs):
            i, s = futs[fut]
            r = fut.result()
            results[i].append(r)
            _log(f"    [{r.status:>13}] {s:<9} {artifacts[i].rel_path or artifacts[i].target} ({r.duration_s}s)")

    built = {a.metadata.get("built_image_tag"): a.target for a in artifacts
             if a.artifact_type == "dockerfile" and a.metadata.get("built_image_tag")}
    explicit = {k: str(v) for k, v in (image_dockerfiles or {}).items()}
    for i, art in enumerate(artifacts):
        df = _dockerfile_for_image(art, explicit, built) if art.artifact_type == "image" else None
        project.artifacts.append(run_artifact_pipeline(art, workdir, timeout_s=timeout_s, scanners=plan[i],
                                                       executions=results[i], dockerfile_for_image=df))

    all_dedup = [f for a in project.artifacts for f in a.deduplicated_findings]
    summary = summarize_findings(all_dedup)
    statuses: dict[str, dict[str, int]] = {}
    versions: dict[str, str] = {}
    for a in project.artifacts:
        for e in a.executions:
            statuses.setdefault(e.scanner, {})[e.status] = statuses.setdefault(e.scanner, {}).get(e.status, 0) + 1
            if e.scanner_version:
                versions[e.scanner] = e.scanner_version
    gaps = [{"artifact": a.rel_path or a.target, **g} for a in project.artifacts for g in a.coverage_gaps]
    confidence: dict[str, int] = {}
    for a in project.artifacts:
        for c in a.correlated_findings:
            confidence[c.confidence] = confidence.get(c.confidence, 0) + 1
    summary.update({"total_artifacts_scanned": len(artifacts), "scanner_statuses": statuses,
                    "scanner_versions": versions, "coverage_gaps": gaps, "analysis_complete": not gaps,
                    "correlation_confidence": confidence})
    project.global_summary = summary

    if save_report:
        payload = to_jsonable(project)
        write_utf8_no_bom(workdir / "project_report.json", json.dumps(payload, indent=2, ensure_ascii=False))
        sarif = correlated_to_sarif([c for a in project.artifacts for c in a.correlated_findings])
        write_utf8_no_bom(workdir / "report.sarif", json.dumps(sarif, indent=2, ensure_ascii=False))
    return project


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):                      # Windows : eviter les erreurs cp1252
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    ap = argparse.ArgumentParser(prog="orchestrator", description="Analyse de securite Docker (SecDevBot).")
    ap.add_argument("target", help="dossier de projet, Dockerfile, fichier compose ou reference d'image")
    ap.add_argument("--out", default="./.secdevbot_cache", help="dossier de sortie (defaut : ./.secdevbot_cache)")
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--only", default="", help="scanners a executer, ex: hadolint,trivy")
    ap.add_argument("--skip", default="", help="scanners a ignorer")
    ap.add_argument("--fail-on", choices=list(SEVERITY_RANK), default="", help="code 1 si un constat atteint ce seuil")
    ap.add_argument("--strict", action="store_true", help="code 3 si la couverture est incomplete")
    ap.add_argument("--assume-image", action="store_true", help="accepter une image sans tag (ex. nginx)")
    ap.add_argument("--map-image", action="append", default=[], metavar="IMAGE=DOCKERFILE",
                    help="Dockerfile ayant produit l'image (attribution CVE -> instruction)")
    a = ap.parse_args(argv)
    mapping = dict(m.split("=", 1) for m in a.map_image if "=" in m)
    split = lambda s: [x for x in s.split(",") if x]  # noqa: E731

    report = run_analysis_pipeline(a.target, Path(a.out), timeout_s=a.timeout, max_workers=a.workers,
                                   only=split(a.only), skip=split(a.skip), image_dockerfiles=mapping,
                                   assume_image=a.assume_image)
    if not report.artifacts:
        return 2
    print(json.dumps(report.global_summary, indent=2, ensure_ascii=False))
    if not any(e.status == "ok" for art in report.artifacts for e in art.executions):
        _log("[ERREUR] Aucun scanner n'a produit de resultat exploitable.")
        return 2
    if a.fail_on and any(SEVERITY_RANK.get(c.severity, 0) >= SEVERITY_RANK[a.fail_on]
                         for art in report.artifacts for c in art.correlated_findings):
        return 1
    if a.strict and report.global_summary.get("coverage_gaps"):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
