# scanners/checkov_runner.py
from __future__ import annotations

from pathlib import Path

from scanners.base import ScanTask, ScannerExecutionResult, create_task, execute_command
from scanners.detector import DetectedArtifact


def build_checkov_task(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180) -> ScanTask:
    return create_task(artifact, scanner="checkov", workdir=workdir, timeout_s=timeout_s, optional=False)


def run_checkov(task: ScanTask) -> ScannerExecutionResult:
    """
    Checkov (framework dockerfile) -> SARIF.

    Points verifies empiriquement (Checkov 3.4.14) :
      * Checkov n'a AUCUN controle Docker Compose (le framework 'yaml' n'execute que des politiques personnalisees) :
        le compose est donc refuse explicitement plutot que "analyse" sans resultat ;
      * Checkov ignore SILENCIEUSEMENT les Dockerfile aux noms non standard (Dockerfile-dev, Containerfile : 0 finding,
        code retour 0) -> le fichier est copie sous le nom 'Dockerfile' dans le dossier d'execution.
    """
    if task.artifact_type != "dockerfile" or not task.is_path:
        why = ("Checkov n'a pas de controles Docker Compose (utiliser KICS)." if task.artifact_type == "docker-compose"
               else "Checkov ne s'applique ici qu'aux Dockerfile locaux.")
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped", error=why)
    target = Path(task.target)
    if not target.is_file():
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "error",
                                      error=f"Fichier cible introuvable : {task.target}")
    argv = ["checkov", "-f", "Dockerfile", "--framework", "dockerfile", "-o", "sarif", "--output-file-path", ".",
            "--soft-fail", "--quiet", "--compact", "--skip-download"]
    return execute_command(task, argv, stage_files={"Dockerfile": target}, report_globs=("*.sarif",))


def scan_with_checkov(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180) -> ScannerExecutionResult:
    return run_checkov(build_checkov_task(artifact, workdir, timeout_s=timeout_s))
