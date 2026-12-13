# scanners/base.py
"""
Socle d'execution des scanners : processus resilients, UTF-8, arbre de processus tue au timeout, statuts honnetes.

Regle d'or : un scanner n'est "ok" que s'il a produit un rapport lisible. Un code retour != 0 sans rapport est une
ERREUR (jamais "aucune vulnerabilite") : un echec silencieux serait pris pour une image saine.
"""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Literal, Mapping, Optional

from scanners.detector import ArtifactType, DetectedArtifact

ExecutionStatus = Literal["ok", "not_installed", "skipped", "unsupported", "timeout", "error", "no_output",
                          "parse_error"]
MAX_JSON_CHECK_BYTES = 80_000_000


@dataclass(frozen=True)
class ScanTask:
    """Tache unitaire d'analyse associee a un scanner et un artefact detecte."""
    scanner: str
    target: str
    artifact_type: ArtifactType
    is_path: bool
    workdir: Path
    timeout_s: int = 120
    optional: bool = False


@dataclass
class ScannerExecutionResult:
    """Resultat brut d'un scanner externe (champs historiques conserves, nouveaux champs optionnels)."""
    scanner: str
    target: str
    artifact_type: ArtifactType
    status: ExecutionStatus
    returncode: Optional[int] = None
    duration_s: float = 0.0
    stdout_path: Optional[Path] = None
    stderr_path: Optional[Path] = None
    report_files: list[Path] = field(default_factory=list)
    error: str = ""
    command: list[str] = field(default_factory=list)
    scanner_version: str = ""
    warnings: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Utilitaires
# --------------------------------------------------------------------------- #
def resolve_executable(executable: str) -> Optional[str]:
    """Cherche un executable dans le dossier de l'interpreteur/venv puis dans le PATH."""
    path = os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")])
    return shutil.which(executable, path=path)


def build_utf8_env(extra_env: Optional[Mapping[str, str]] = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update({"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "NO_COLOR": "1"})
    if extra_env:
        env.update(extra_env)
    return env


def write_utf8_no_bom(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(content)
    return path


def read_utf8_text(path: Path) -> str:
    """Lecture UTF-8 (avec/sans BOM) ; reessaie si le fichier est verrouille (antivirus/Windows)."""
    for _ in range(5):
        try:
            with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
                return f.read()
        except PermissionError:
            time.sleep(0.2)
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        return f.read()


def run_process(argv: list[str], timeout_s: int, cwd: Optional[Path] = None,
                env: Optional[Mapping[str, str]] = None) -> tuple[Optional[int], str, str, bool]:
    """(returncode, stdout, stderr, timed_out). Tue tout l'arbre de processus au timeout (semgrep-core, trivy...)."""
    kw: dict = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True,
                    encoding="utf-8", errors="replace", env=dict(env) if env else None,
                    cwd=str(cwd) if cwd else None)
    if os.name == "posix":
        kw["start_new_session"] = True
    proc = subprocess.Popen(argv, **kw)
    try:
        out, err = proc.communicate(timeout=timeout_s)
        return proc.returncode, out or "", err or "", False
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
        except Exception:  # noqa: BLE001
            proc.kill()
        out, err = proc.communicate()
        return None, out or "", err or "", True


_VERSION_CACHE: dict[str, str] = {}


def tool_version(executable: str, args: Iterable[str] = ("--version",)) -> str:
    """Premiere version trouvee dans la sortie de l'outil (mise en cache) ; utile pour la reproductibilite."""
    import re
    if executable in _VERSION_CACHE:
        return _VERSION_CACHE[executable]
    exe = resolve_executable(executable)
    version = ""
    if exe:
        try:
            _, out, err, _ = run_process([exe, *args], 30)
            m = re.search(r"\d+\.\d+(?:\.\d+)?", out or err)
            version = m.group(0) if m else ""
        except Exception:  # noqa: BLE001
            version = ""
    _VERSION_CACHE[executable] = version
    return version


def docker_available(timeout_s: int = 8) -> bool:
    """True si le CLI docker repond ET que le daemon est joignable."""
    exe = resolve_executable("docker")
    if not exe:
        return False
    try:
        rc, *_ = run_process([exe, "info", "--format", "{{.ServerVersion}}"], timeout_s)
        return rc == 0
    except Exception:  # noqa: BLE001
        return False


def build_docker_argv(image: str, args: list[str], *, mounts: Iterable[tuple[str, str, bool]] = (),
                      network_none: bool = False) -> list[str]:
    """docker run --rm [--network none] [-v hote:conteneur[:ro]] image args. mounts = (hote, conteneur, lecture_seule)."""
    argv = ["docker", "run", "--rm"]
    if network_none:
        argv += ["--network", "none"]
    for host, cont, ro in mounts:
        argv += ["-v", f"{host}:{cont}{':ro' if ro else ''}"]
    return argv + [image, *args]


def _report_ok(path: Path) -> bool:
    try:
        if path.stat().st_size == 0:
            return False
        if path.suffix.lower() in (".json", ".sarif") and path.stat().st_size <= MAX_JSON_CHECK_BYTES:
            json.loads(read_utf8_text(path))
        return True
    except (OSError, ValueError):
        return False


def _skipped(task: ScanTask, status: ExecutionStatus, msg: str) -> ScannerExecutionResult:
    return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, status, error=msg)


def execute_command(task: ScanTask, argv: list[str], *, capture_stdout_as: Optional[str] = None,
                    extra_env: Optional[Mapping[str, str]] = None,
                    stage_files: Optional[Mapping[str, Path]] = None,
                    report_globs: tuple[str, ...] = ("*.sarif", "*.json"),
                    version_args: Optional[Iterable[str]] = ("--version",),
                    run_dir: Optional[Path] = None) -> ScannerExecutionResult:
    """
    Execute un scanner dans un dossier isole (cwd). Ne leve jamais d'exception.
      stage_files   : {nom: chemin} copies dans le dossier d'execution (ex. Dockerfile-dev -> Dockerfile, car Checkov
                      et Trivy ignorent silencieusement les noms non standard) ;
      "{RUN_DIR}"   : remplace dans argv par le chemin absolu du dossier d'execution (montages docker) ;
      report_globs  : motifs des rapports a collecter (evite d'attraper des JSON sans rapport avec le scanner) ;
      run_dir       : reutiliser un dossier existant (etapes multiples, ex. docker save puis dockle).
    """
    if not argv:
        return _skipped(task, "skipped", "Commande vide (tache ignoree).")
    run_dir = run_dir or task.workdir / f"{task.scanner}_{uuid.uuid4().hex[:8]}"
    run_dir.mkdir(parents=True, exist_ok=True)
    run_abs = str(run_dir.resolve())
    argv = [a.replace("{RUN_DIR}", run_abs) for a in argv]

    exe = resolve_executable(argv[0])
    if not exe:
        msg = f"Executable introuvable : {argv[0]}"
        return _skipped(task, "skipped" if task.optional else "not_installed",
                        msg + (" (scanner optionnel ignore)" if task.optional else ""))

    for name, src in (stage_files or {}).items():
        shutil.copyfile(src, run_dir / name)

    cmd = [exe, *argv[1:]]
    version = tool_version(argv[0], version_args) if version_args else ""
    stdout_file, stderr_file = run_dir / "stdout.log", run_dir / "stderr.log"
    t0 = time.perf_counter()
    try:
        rc, out, err, timed_out = run_process(cmd, task.timeout_s, run_dir, build_utf8_env(extra_env))
    except OSError as exc:
        return ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "error",
                                      duration_s=round(time.perf_counter() - t0, 3), command=argv,
                                      scanner_version=version, error=f"Erreur systeme au lancement : {exc}")
    elapsed = round(time.perf_counter() - t0, 3)
    write_utf8_no_bom(stdout_file, out)
    write_utf8_no_bom(stderr_file, err)
    res = ScannerExecutionResult(task.scanner, task.target, task.artifact_type, "ok", returncode=rc,
                                 duration_s=elapsed, stdout_path=stdout_file, stderr_path=stderr_file,
                                 command=argv, scanner_version=version)
    if timed_out:
        res.status, res.error = "timeout", f"Delai depasse apres {task.timeout_s}s."
        return res

    reports: list[Path] = []
    if capture_stdout_as and out.strip().startswith(("{", "[")):
        reports.append(write_utf8_no_bom(run_dir / capture_stdout_as, out))
    for pattern in report_globs:
        for f in sorted(run_dir.rglob(pattern)):
            if f not in reports and f.name not in {"stdout.log", "stderr.log"}:
                reports.append(f)
    valid = [f for f in reports if _report_ok(f)]
    res.report_files = valid
    if valid:
        if len(valid) < len(reports):
            res.warnings.append("Un rapport illisible ou vide a ete ignore.")
        return res
    tail = (err or out or "").strip()[-500:]
    if rc not in (0, None):
        res.status, res.error = "error", tail or f"Echec du scanner (code retour {rc})."
    else:
        res.status, res.error = "no_output", "Code retour 0 mais aucun rapport exploitable : resultat NON fiable."
    return res


def create_task(artifact: DetectedArtifact, scanner: str, workdir: Path, *, timeout_s: int = 120,
                optional: bool = False) -> ScanTask:
    return ScanTask(scanner=scanner, target=artifact.target, artifact_type=artifact.artifact_type,
                    is_path=artifact.is_path, workdir=workdir, timeout_s=timeout_s, optional=optional)


def to_jsonable(obj):
    """Conversion recursive (dataclasses, Path, tuples) pour json.dumps."""
    import dataclasses
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: to_jsonable(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, dict):
        return {str(k): to_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [to_jsonable(v) for v in obj]
    return obj
