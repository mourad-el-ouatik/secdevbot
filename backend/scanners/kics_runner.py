# scanners/kics_runner.py
"""KICS pour Docker Compose (ni Checkov ni Trivy ne l'analysent). Binaire natif si present, sinon conteneur officiel."""
from __future__ import annotations

import os
from pathlib import Path

from scanners.base import (ScanTask, ScannerExecutionResult, build_docker_argv, create_task, execute_command,
                           resolve_executable)
from scanners.detector import DetectedArtifact

# A epingler par digest apres verification (un outil de securite ne devrait pas etre tire en ':latest').
KICS_IMAGE = os.environ.get("SECDEVBOT_KICS_IMAGE", "checkmarx/kics:latest")
_COMMON = ["--type", "DockerCompose", "--report-formats", "sarif", "--output-name", "kics",
           "--ignore-on-exit", "results", "--no-progress", "--log-level", "ERROR", "--no-color"]


def build_kics_task(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180) -> ScanTask:
    return create_task(artifact, scanner="kics", workdir=workdir, timeout_s=timeout_s, optional=False)


def run_kics(task: ScanTask) -> ScannerExecutionResult:
    if task.artifact_type != "docker-compose" or not task.is_path:
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped",
                                      error="KICS ne s'applique ici qu'aux fichiers Docker Compose.")
    target = Path(task.target).resolve()
    if not target.is_file():
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "error",
                                      error=f"Fichier cible introuvable : {task.target}")
    if resolve_executable("kics"):
        argv = ["kics", "scan", "-p", str(target), "-o", ".", *_COMMON]
        if os.environ.get("KICS_QUERIES_PATH"):
            argv += ["-q", os.environ["KICS_QUERIES_PATH"]]
        return execute_command(task, argv, report_globs=("*.sarif",), version_args=("version",))
    # Conteneur : sources en LECTURE SEULE, sortie dans le dossier d'execution (monte sur /output)
    argv = build_docker_argv(KICS_IMAGE, ["scan", "-p", f"/src/{target.name}", "-o", "/output", *_COMMON],
                             mounts=[(str(target.parent), "/src", True), ("{RUN_DIR}", "/output", False)])
    return execute_command(task, argv, report_globs=("*.sarif",), version_args=None)


def scan_with_kics(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180) -> ScannerExecutionResult:
    return run_kics(build_kics_task(artifact, workdir, timeout_s=timeout_s))
