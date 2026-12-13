# scanners/dockle_runner.py
"""Dockle (bonnes pratiques CIS sur images). Binaire natif si present ; sinon conteneur officiel via `docker save`."""
from __future__ import annotations

import os
import uuid
from pathlib import Path

from scanners.base import (ScanTask, ScannerExecutionResult, build_docker_argv, create_task, docker_available,
                           execute_command, resolve_executable, run_process)
from scanners.detector import DetectedArtifact

DOCKLE_IMAGE = os.environ.get("SECDEVBOT_DOCKLE_IMAGE", "goodwithtech/dockle:v0.4.14")


def build_dockle_task(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 300) -> ScanTask:
    return create_task(artifact, scanner="dockle", workdir=workdir, timeout_s=timeout_s, optional=True)


def run_dockle(task: ScanTask) -> ScannerExecutionResult:
    """
    1) binaire `dockle` si installe ;
    2) sinon (Windows) : `docker save` -> conteneur dockle avec `--input` sur l'archive (PAS de montage du socket Docker,
       operation privilegiee d'apres la specification) ;
    3) sinon : 'skipped' (scanner optionnel), a signaler comme lacune de couverture.
    """
    if task.artifact_type != "image" or task.is_path:
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped",
                                      error="Dockle ne s'applique qu'aux images Docker.")
    if resolve_executable("dockle"):
        argv = ["dockle", "--format", "sarif", "-o", "dockle.sarif", "--exit-code", "0", task.target]
        return execute_command(task, argv, report_globs=("*.sarif",), version_args=("--version",))
    if not docker_available():
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped",
                                      error="Dockle absent et Docker indisponible : scanner ignore.")
    run_dir = task.workdir / f"dockle_{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True, exist_ok=True)
    tar = run_dir / "image.tar"
    docker = resolve_executable("docker") or "docker"
    rc, _, err, timed_out = run_process([docker, "save", "-o", str(tar), task.target], task.timeout_s)
    if timed_out or rc != 0 or not tar.exists():
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "timeout" if timed_out else "error",
                                      returncode=rc, error=(err.strip()[-400:] or "docker save a echoue"))
    argv = build_docker_argv(DOCKLE_IMAGE, ["--input", "/work/image.tar", "-f", "sarif", "-o", "/work/dockle.sarif",
                                            "--exit-code", "0"], mounts=[("{RUN_DIR}", "/work", False)],
                             network_none=True)
    try:
        return execute_command(task, argv, run_dir=run_dir, report_globs=("dockle.sarif",), version_args=None)
    finally:
        tar.unlink(missing_ok=True)                     # l'archive peut peser plusieurs Go


def scan_image_with_dockle(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 300) -> ScannerExecutionResult:
    return run_dockle(build_dockle_task(artifact, workdir, timeout_s=timeout_s))
