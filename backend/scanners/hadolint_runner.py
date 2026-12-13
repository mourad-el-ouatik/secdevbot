# scanners/hadolint_runner.py
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from scanners.base import ScanTask, ScannerExecutionResult, create_task, execute_command
from scanners.detector import DetectedArtifact


def build_hadolint_task(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 60) -> ScanTask:
    return create_task(artifact, scanner="hadolint", workdir=workdir, timeout_s=timeout_s, optional=False)


def find_hadolint_config(dockerfile: Path) -> Optional[Path]:
    """
    .hadolint.yaml / .hadolint.yml : variable SECDEVBOT_HADOLINT_CONFIG, sinon recherche en remontant (5 niveaux).
    Necessaire car le scanner s'execute dans un dossier isole : sa decouverte automatique de config ne voit plus le projet.
    """
    env = os.environ.get("SECDEVBOT_HADOLINT_CONFIG")
    if env and Path(env).is_file():
        return Path(env).resolve()
    cur = dockerfile.resolve().parent
    for _ in range(5):
        for name in (".hadolint.yaml", ".hadolint.yml"):
            if (cur / name).is_file():
                return cur / name
        if cur.parent == cur:
            break
        cur = cur.parent
    return None


def run_hadolint(task: ScanTask) -> ScannerExecutionResult:
    """Hadolint -> SARIF (stdout capture). 'skipped' si l'artefact n'est pas un Dockerfile local."""
    if task.artifact_type != "dockerfile" or not task.is_path:
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped",
                                      error="Hadolint ne s'applique qu'aux fichiers Dockerfile locaux.")
    target = Path(task.target)
    if not target.is_file():
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "error",
                                      error=f"Fichier cible introuvable : {task.target}")
    cfg = find_hadolint_config(target)
    argv = ["hadolint", "--no-fail", "--no-color", "-f", "sarif"] + (["--config", str(cfg)] if cfg else []) \
        + [str(target)]
    res = execute_command(task, argv, capture_stdout_as="hadolint.sarif", report_globs=("hadolint.sarif",))
    if cfg:
        res.warnings.append(f"Configuration Hadolint utilisee : {cfg}")
    return res


def scan_dockerfile_with_hadolint(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 60) -> ScannerExecutionResult:
    return run_hadolint(build_hadolint_task(artifact, workdir, timeout_s=timeout_s))
