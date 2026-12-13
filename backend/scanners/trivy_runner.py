# scanners/trivy_runner.py
"""
Trivy : `config` sur un Dockerfile (SARIF) et `image` (JSON, pour la correlation CVE -> couche).

Verifie avec Trivy 0.77 : Trivy ne scanne pas docker-compose (0 resultat) ; il ignore silencieusement
'Dockerfile-dev' (stage sous le nom 'Dockerfile') ; un echec fatal (ex. base de vulnerabilites injoignable) rend
code 1 SANS rapport ; le JSON d'image fournit Metadata.DiffIDs, ImageConfig.history et Layer.DiffID par finding.
"""
from __future__ import annotations

import os
import threading
from pathlib import Path

from scanners.base import ScanTask, ScannerExecutionResult, create_task, execute_command
from scanners.detector import DetectedArtifact

# Un seul scan d'image a la fois : le cache Trivy (BoltDB) est verrouille en ecriture, des scans paralleles
# sur le meme cache echouent. Le cache est partage (la base de vulnerabilites n'est telechargee qu'une fois).
_IMAGE_LOCK = threading.Lock()
IMAGE_REPORT = "trivy-image.json"


def shared_cache_dir() -> Path:
    base = os.environ.get("SECDEVBOT_CACHE_DIR")
    path = Path(base) / "trivy" if base else Path.home() / ".cache" / "secdevbot" / "trivy"
    path.mkdir(parents=True, exist_ok=True)
    return path


def build_trivy_task(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180) -> ScanTask:
    return create_task(artifact, scanner="trivy", workdir=workdir, timeout_s=timeout_s, optional=False)


def build_trivy_argv(task: ScanTask) -> list[str]:
    """Ligne de commande (relative au dossier d'execution) adaptee au type d'artefact."""
    if task.artifact_type == "image" and not task.is_path:
        argv = ["trivy", "image", "--quiet", "--no-progress", "--scanners",
                os.environ.get("SECDEVBOT_TRIVY_SCANNERS", "vuln,secret"), "--format", "json", "-o", IMAGE_REPORT,
                "--timeout", f"{task.timeout_s}s"]
        if os.environ.get("SECDEVBOT_TRIVY_SKIP_DB_UPDATE") == "1":
            argv.append("--skip-db-update")
        return argv + [task.target]
    return ["trivy", "config", "--quiet", "--skip-check-update", "--exit-code", "0", "--format", "sarif",
            "-o", "trivy.sarif", "Dockerfile"]


def run_trivy(task: ScanTask) -> ScannerExecutionResult:
    if task.artifact_type == "docker-compose":
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped",
                                      error="Trivy n'analyse pas les fichiers Docker Compose (utiliser KICS).")
    if task.artifact_type not in {"dockerfile", "image"}:
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "skipped",
                                      error=f"Type d'artefact non supporte par Trivy : {task.artifact_type}")
    env = {"TRIVY_CACHE_DIR": str(shared_cache_dir()), "TRIVY_DISABLE_TELEMETRY": "true"}
    argv = build_trivy_argv(task)
    if task.artifact_type == "image":
        with _IMAGE_LOCK:
            return execute_command(task, argv, extra_env=env, report_globs=(IMAGE_REPORT,))
    target = Path(task.target)
    if not target.is_file():
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "error",
                                      error=f"Fichier cible introuvable : {task.target}")
    return execute_command(task, argv, extra_env=env, stage_files={"Dockerfile": target}, report_globs=("*.sarif",))


def scan_with_trivy(artifact: DetectedArtifact, workdir: Path, *, timeout_s: int = 180) -> ScannerExecutionResult:
    # Premier scan d'image : telechargement de la base (plusieurs centaines de Mo) -> delai plus genereux
    if artifact.artifact_type == "image":
        timeout_s = max(timeout_s, 600)
    return run_trivy(build_trivy_task(artifact, workdir, timeout_s=timeout_s))
