# scanners/detector.py
"""
Detection des artefacts Docker (Dockerfile, docker-compose, image) et des scanners adaptes.

API publique (retro-compatible avec la premiere version) :
    detect_artifact(target)   -> DetectedArtifact | None     un fichier ou une reference d'image
    detect_project(root)      -> ProjectDetection            tout un projet (parcours recursif)
    detect(target)            -> list[DetectedArtifact]      dossier, fichier ou image (point d'entree unifie)
    parse_image_ref(value)    -> ImageRef | None             grammaire Docker complete (registre/tag/digest)
    inspect_dockerfile(text)  -> dict                        stages, images de base, USER final, HEALTHCHECK...
    installed_scanners()      -> set[str]                    scanners reellement installes (ex. Dockle absent sous Windows)

Principes :
  * jamais d'exception sur un fichier illisible/invalide : on remonte un avertissement et l'artefact reste liste
    (un YAML casse ne doit pas disparaitre silencieusement) ;
  * un compose est "deplie" : ses `build:` pointent vers des Dockerfiles, ses `image:` vers des images ;
  * aucune valeur de variable de build n'est enregistree (seulement les noms) pour ne pas propager de secrets.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Literal, Mapping, Optional

try:  # PyYAML est deja une dependance de Checkov ; reste optionnel ici
    import yaml
except ImportError:  # pragma: no cover
    yaml = None  # type: ignore[assignment]

ArtifactType = Literal["dockerfile", "docker-compose", "image"]

# Scanners recommandes par type (ordre d'execution souhaite).
# NB : ni Checkov 3.4 ni Trivy 0.77 n'ont de controles Docker Compose (verifie : 0 resultat) -> KICS.
ARTIFACT_SCANNERS: dict[ArtifactType, tuple[str, ...]] = {
    "dockerfile": ("hadolint", "checkov", "trivy"),
    "docker-compose": ("kics",),
    "image": ("trivy", "dockle"),
}
# Un scanner est "disponible" si l'un de ses executables est present (KICS et Dockle peuvent tourner via Docker).
SCANNER_EXECUTABLES = {"hadolint": ("hadolint",), "checkov": ("checkov",), "trivy": ("trivy",),
                       "dockle": ("dockle", "docker"), "kics": ("kics", "docker")}

SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__", ".idea", ".vscode",
                       ".tox", ".mypy_cache", ".pytest_cache", ".secdevbot", "site-packages", ".terraform"})
MAX_SNIFF_BYTES = 512_000
MAX_FILES = 100_000
MAX_COMPOSE_DEPTH = 5
TYPE_ORDER = {"dockerfile": 0, "docker-compose": 1, "image": 2}


# --------------------------------------------------------------------------- #
# Modeles
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class ImageRef:
    """Reference d'image decomposee selon la grammaire Docker."""

    raw: str
    repository: str
    registry: Optional[str] = None
    tag: Optional[str] = None
    digest: Optional[str] = None

    @property
    def canonical(self) -> str:
        """Nom complet (docker.io/library/nginx:1.25) utile pour interroger un registre."""
        registry = self.registry or "docker.io"
        repo = self.repository
        if registry in ("docker.io", "index.docker.io") and "/" not in repo:
            repo = f"library/{repo}"
        out = f"{registry}/{repo}"
        if self.tag:
            out += f":{self.tag}"
        if self.digest:
            out += f"@{self.digest}"
        return out

    @property
    def pinned_by_digest(self) -> bool:
        return self.digest is not None

    @property
    def uses_latest(self) -> bool:
        return self.digest is None and (self.tag is None or self.tag == "latest")

    def to_dict(self) -> dict:
        return {"raw": self.raw, "registry": self.registry, "repository": self.repository, "tag": self.tag,
                "digest": self.digest, "canonical": self.canonical, "pinned_by_digest": self.pinned_by_digest,
                "uses_latest": self.uses_latest}


@dataclass(frozen=True)
class DetectedArtifact:
    """Artefact Docker detecte et liste ordonnee des scanners adaptes."""

    target: str
    artifact_type: ArtifactType
    is_path: bool
    scanners: tuple[str, ...]
    # --- champs ajoutes (tous optionnels : la construction historique a 4 arguments reste valide)
    detected_by: str = ""                       # name | content | ref-syntax | local-image | compose-build | ...
    project_root: str = ""
    rel_path: str = ""                          # chemin relatif a project_root (posix) ou reference d'image
    unavailable_scanners: tuple[str, ...] = ()  # recommandes mais non installes -> lacune a signaler dans le rapport
    used_by: tuple[str, ...] = ()               # "compose.yml::service" qui reference cet artefact
    image: Optional[ImageRef] = None
    warnings: tuple[str, ...] = ()
    metadata: dict = field(default_factory=dict, compare=False, hash=False)

    def to_dict(self) -> dict:
        return {"target": self.target, "artifact_type": self.artifact_type, "is_path": self.is_path,
                "scanners": list(self.scanners), "unavailable_scanners": list(self.unavailable_scanners),
                "detected_by": self.detected_by, "project_root": self.project_root, "rel_path": self.rel_path,
                "used_by": list(self.used_by), "image": self.image.to_dict() if self.image else None,
                "warnings": list(self.warnings), "metadata": self.metadata}


@dataclass(frozen=True)
class ProjectDetection:
    root: str
    artifacts: tuple[DetectedArtifact, ...]
    warnings: tuple[str, ...] = ()

    def by_type(self, artifact_type: str) -> list[DetectedArtifact]:
        return [a for a in self.artifacts if a.artifact_type == artifact_type]

    def to_dict(self) -> dict:
        return {"root": self.root, "artifact_count": len(self.artifacts),
                "artifacts": [a.to_dict() for a in self.artifacts], "warnings": list(self.warnings)}


# --------------------------------------------------------------------------- #
# Scanners disponibles
# --------------------------------------------------------------------------- #
def installed_scanners(names: Optional[Iterable[str]] = None) -> set[str]:
    """Scanners presents sur la machine (PATH + dossier du venv courant)."""
    path = os.pathsep.join([str(Path(sys.executable).parent), os.environ.get("PATH", "")])
    wanted = set(names) if names is not None else None
    return {n for n, exes in SCANNER_EXECUTABLES.items()
            if (wanted is None or n in wanted) and any(shutil.which(e, path=path) for e in exes)}


def select_scanners(artifact_type: str, available: Optional[Iterable[str]] = None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(scanners utilisables, scanners recommandes mais indisponibles). available=None -> pas de filtrage."""
    recommended = ARTIFACT_SCANNERS.get(artifact_type, ())  # type: ignore[call-overload]
    if available is None:
        return recommended, ()
    avail = set(available)
    return tuple(s for s in recommended if s in avail), tuple(s for s in recommended if s not in avail)


# --------------------------------------------------------------------------- #
# Lecture de fichiers
# --------------------------------------------------------------------------- #
def _read_head(path: Path, max_chars: int = 16000) -> str:
    try:
        with open(path, encoding="utf-8-sig", errors="replace") as f:
            text = f.read(max_chars)
    except OSError:
        return ""
    return "" if "\x00" in text else text      # fichier binaire


def _read_text(path: Path, max_bytes: int = 2_000_000) -> str:
    return _read_head(path, max_bytes)


# --------------------------------------------------------------------------- #
# Images Docker : grammaire de reference
# --------------------------------------------------------------------------- #
_NAME_COMPONENT = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$")
_TAG = re.compile(r"^\w[\w.-]{0,127}$")
_DIGEST = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[-_+.][A-Za-z][A-Za-z0-9]*)*:[0-9a-fA-F]{32,}$")
_HOST = re.compile(r"^(?:localhost|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)"
                   r"(?::\d{1,5})?$")
IMAGE_REF_RE = re.compile(r"^(?:[A-Za-z0-9.-]+(?::\d+)?/)?(?:[a-z0-9._-]+/)*[a-z0-9._-]+"
                          r"(?::[\w.-]{1,128})?(?:@[A-Za-z][A-Za-z0-9]*:[0-9a-fA-F]{32,})?$")  # compat (ancienne regex, plus tolerante)


def parse_image_ref(value: str, *, require_tag_or_digest: bool = False) -> Optional[ImageRef]:
    """Decompose `[registre[:port]/]depot[:tag][@digest]`. None si la chaine n'est pas une reference valide."""
    s = value.strip() if isinstance(value, str) else ""
    if not s or len(s) > 255 or re.search(r"\s", s):
        return None
    if s.startswith(("-", ".", "/", "~")) or "\\" in s or re.match(r"^[A-Za-z]:[/\\]", s):
        return None                                   # chemin de fichier / option, pas une image
    digest = None
    if "@" in s:
        s, _, digest = s.partition("@")
        if not _DIGEST.match(digest):
            return None
    parts = s.split("/")
    tag = None
    if ":" in parts[-1]:
        parts[-1], _, tag = parts[-1].rpartition(":")
        if not _TAG.match(tag):
            return None
    registry = None
    if len(parts) > 1 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry = parts.pop(0)
        if not _HOST.match(registry):
            return None
    if not parts or not all(_NAME_COMPONENT.match(p) for p in parts):
        return None
    if require_tag_or_digest and not tag and not digest:
        return None
    return ImageRef(raw=value.strip(), repository="/".join(parts), registry=registry, tag=tag, digest=digest)


def is_docker_image_ref(value: str, strict: bool = True) -> bool:
    """strict=True : exige un tag ou un digest (evite de confondre un mot quelconque avec une image)."""
    candidate = value.strip()
    if not candidate or Path(candidate).exists():
        return False
    return parse_image_ref(candidate, require_tag_or_digest=strict) is not None


def local_image_exists(ref: str, timeout: int = 10) -> bool:
    """True si l'image est presente dans le daemon Docker local (necessite le CLI docker)."""
    docker = shutil.which("docker")
    if not docker or parse_image_ref(ref) is None:    # la validation interdit toute injection d'option
        return False
    try:
        return subprocess.run([docker, "image", "inspect", ref], capture_output=True, timeout=timeout).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


# --------------------------------------------------------------------------- #
# Interpolation de variables (${VAR}, ${VAR:-def}, ${VAR-def}, ${VAR:+alt}, ${VAR:?err}, $VAR, $$)
# --------------------------------------------------------------------------- #
_VAR = re.compile(r"\$(?:\$|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^}]*))?\}|([A-Za-z_][A-Za-z0-9_]*))")


def interpolate(value: str, env: Mapping[str, str]) -> tuple[str, list[str]]:
    """Retourne (valeur, variables non resolues). Une variable sans valeur ni defaut est laissee telle quelle."""
    unresolved: list[str] = []

    def repl(m: re.Match) -> str:
        whole = m.group(0)
        if whole == "$$":
            return "$"
        name, op, arg = m.group(1) or m.group(4), m.group(2), m.group(3) or ""
        val = env.get(name)
        if op is None:
            if val is None:
                unresolved.append(name)
                return whole
            return val
        is_set = val is not None and (val != "" or not op.startswith(":"))
        if op[-1] == "-":
            return val if is_set else arg                  # type: ignore[return-value]
        if op[-1] == "+":
            return arg if is_set else ""
        if is_set:                                         # '?'
            return val                                     # type: ignore[return-value]
        unresolved.append(name)
        return whole

    return _VAR.sub(repl, value), unresolved


def _load_dotenv(directory: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    for line in _read_head(directory / ".env", 100_000).splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        k = re.sub(r"^export\s+", "", k.strip())
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        elif " #" in v:
            v = v.split(" #", 1)[0].rstrip()
        env[k] = v
    return env


# --------------------------------------------------------------------------- #
# Dockerfile : analyse legere (le moteur de correlation fera son propre parsing fin)
# --------------------------------------------------------------------------- #
def _logical_instructions(text: str) -> list[tuple[int, str, str]]:
    """[(ligne, INSTRUCTION, arguments)] : delegue au parseur partage (continuations, escape, heredocs)."""
    from scanners.dockerfile_parser import parse_instructions
    return [(i.start_line, i.instruction, i.arguments) for i in parse_instructions(text)]


def inspect_dockerfile(text: str) -> dict:
    """Resume structurel : stages, images de base (resolues via ARG), USER final, HEALTHCHECK, ports exposes."""
    global_args: dict[str, str] = {}
    stages: list[dict] = []
    names: set[str] = set()
    unresolved: set[str] = set()
    user = None
    healthcheck, expose, seen_from, count = False, [], False, 0
    for line, instr, args in _logical_instructions(text):
        count += 1
        if instr == "ARG" and not seen_from:
            first = args.split()[0] if args.split() else ""
            k, eq, v = first.partition("=")
            if k and eq:
                global_args[k] = v.strip("\"'")
        elif instr == "FROM":
            seen_from = True
            toks = [t for t in args.split() if not t.startswith("--")]
            base = toks[0] if toks else ""
            alias = toks[2] if len(toks) >= 3 and toks[1].lower() == "as" else None
            resolved, unres = interpolate(base, global_args)
            unresolved.update(unres)
            scratch, from_stage = resolved.lower() == "scratch", resolved.lower() in names
            ref = None if (scratch or from_stage or unres) else parse_image_ref(resolved)
            stages.append({"index": len(stages), "line": line, "name": alias, "base": base, "base_resolved": resolved,
                           "scratch": scratch, "from_previous_stage": from_stage,
                           "base_image": ref.to_dict() if ref else None})
            if alias:
                names.add(alias.lower())
            user, healthcheck, expose = None, False, []
        elif instr == "USER":
            user = args.split()[0] if args.split() else None
        elif instr == "EXPOSE":
            expose += re.findall(r"\d{1,5}(?:-\d{1,5})?(?:/\w+)?", args)
        elif instr == "HEALTHCHECK":
            healthcheck = not args.upper().startswith("NONE")
    external = [s["base_image"] for s in stages if s["base_image"]]
    return {"stages": stages, "stage_count": len(stages), "base_images": external,
            "final_user": user or "root (implicite)" if stages else None, "final_stage_has_healthcheck": healthcheck,
            "final_stage_exposed_ports": expose, "instruction_count": count,
            "unresolved_args": sorted(unresolved)}


# --------------------------------------------------------------------------- #
# Docker Compose
# --------------------------------------------------------------------------- #
@dataclass
class ComposeInfo:
    valid: bool = True
    error: str = ""
    services: dict = field(default_factory=dict)
    includes: list = field(default_factory=list)          # [Path]
    warnings: list = field(default_factory=list)

    def metadata(self) -> dict:
        svcs = {}
        for name, s in self.services.items():
            b = s.get("build")
            svcs[name] = {"image": s.get("image"), "image_unresolved_vars": s.get("image_unresolved") or [],
                          "profiles": s.get("profiles") or [],
                          "build": None if not b else {k: (str(v) if isinstance(v, Path) else v)
                                                       for k, v in b.items() if k != "args"}}
        return {"yaml_valid": self.valid, "service_count": len(svcs), "services": svcs,
                "includes": [str(p) for p in self.includes]}


_REMOTE_CTX = re.compile(r"^(?:https?://|git@|git://|ssh://|github\.com/)", re.I)


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def parse_compose(path: Path, project_root: Optional[Path] = None, env: Optional[Mapping[str, str]] = None) -> ComposeInfo:
    """Extrait services, contextes de build -> Dockerfiles, images et includes. Ne leve jamais d'exception."""
    info = ComposeInfo()
    path = Path(path)
    root = project_root or path.parent
    if yaml is None:
        info.valid, info.error = False, "PyYAML absent : compose non analyse en profondeur"
        info.warnings.append(info.error)
        return info
    text = _read_text(path)
    if not text.strip():
        info.warnings.append("Fichier compose vide ou illisible")
        return info
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        info.valid = False
        info.error = f"YAML invalide ligne {mark.line + 1}" if mark else "YAML invalide"
        info.warnings.append(f"{info.error} : le fichier ne peut pas etre analyse par les scanners")
        return info
    if not isinstance(data, dict):
        info.warnings.append("Racine du compose inattendue (mapping attendu)")
        return info

    local_env = {**_load_dotenv(path.parent), **(env or {})}
    for inc in (data.get("include") or []):
        p = inc if isinstance(inc, str) else (inc.get("path") if isinstance(inc, dict) else None)
        for item in ([p] if isinstance(p, str) else (p or [])):
            if isinstance(item, str):
                info.includes.append((path.parent / interpolate(item, local_env)[0]).resolve())

    services = data.get("services")
    if services is None:
        if not data.get("include"):
            info.warnings.append("Aucune section 'services' dans le fichier compose")
        return info
    if not isinstance(services, dict):
        info.warnings.append("Section 'services' invalide")
        return info

    for name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        entry: dict = {"image": None, "image_unresolved": [], "build": None, "profiles": svc.get("profiles") or []}
        image = svc.get("image")
        if isinstance(image, str):
            val, unres = interpolate(image, local_env)
            entry["image"], entry["image_unresolved"] = (val if not unres else None), unres
            if unres:
                info.warnings.append(f"service '{name}' : image dependante de variables non definies ({', '.join(unres)})")
        build = svc.get("build")
        if build is not None:
            ctx_raw = build if isinstance(build, str) else (build.get("context") if isinstance(build, dict) else None)
            ctx_raw = interpolate(str(ctx_raw), local_env)[0] if ctx_raw is not None else "."
            b: dict = {"context": ctx_raw, "remote": bool(_REMOTE_CTX.match(ctx_raw)), "dockerfile": None,
                       "dockerfile_exists": False, "inline": False, "target": None, "arg_names": []}
            if isinstance(build, dict):
                b["target"] = build.get("target")
                args = build.get("args")
                b["arg_names"] = sorted(args.keys() if isinstance(args, dict) else
                                        [str(a).split("=", 1)[0] for a in (args or [])])
                b["inline"] = "dockerfile_inline" in build
            if b["remote"]:
                info.warnings.append(f"service '{name}' : contexte de build distant ({ctx_raw}) non analyse")
            elif b["inline"]:
                info.warnings.append(f"service '{name}' : dockerfile_inline (pas de fichier a analyser)")
            else:
                ctx = (path.parent / ctx_raw).resolve()
                if not _is_within(ctx, root):
                    info.warnings.append(f"service '{name}' : contexte de build hors du projet ({ctx_raw})")
                df_name = build.get("dockerfile") if isinstance(build, dict) else None
                candidates = [df_name] if df_name else ["Dockerfile", "Containerfile"]
                for cand in candidates:
                    df = Path(interpolate(str(cand), local_env)[0])
                    df = df if df.is_absolute() else ctx / df
                    if df.is_file():
                        b["dockerfile"], b["dockerfile_exists"] = str(df.resolve()), True
                        break
                else:
                    info.warnings.append(f"service '{name}' : Dockerfile introuvable dans le contexte {ctx_raw}")
            entry["build"] = b
        info.services[str(name)] = entry
    return info


# --------------------------------------------------------------------------- #
# Classification de fichiers
# --------------------------------------------------------------------------- #
_COMPOSE_NAME_RE = re.compile(r"^(?:docker[-_]?)?compose(?:[-_.][\w.-]*)?\.ya?ml$")
_NON_DOCKERFILE_SUFFIXES = {".md", ".rst", ".txt~", ".html", ".json", ".yml", ".yaml", ".py", ".sh", ".bak", ".orig",
                            ".swp", ".zip", ".tar", ".gz", ".log", ".png", ".jpg"}
_DOCKERFILE_SNIFF_SUFFIXES = {"", ".dev", ".prod", ".production", ".staging", ".test", ".local", ".tpl", ".template"}


def _dockerfile_name_match(name: str) -> bool:
    n = name.lower()
    if n in ("dockerfile", "containerfile"):
        return True
    for prefix in ("dockerfile", "containerfile"):
        if n.startswith(prefix) and len(n) > len(prefix) and n[len(prefix)] in ".-_":
            return Path(n).suffix not in _NON_DOCKERFILE_SUFFIXES
    return n.endswith((".dockerfile", ".containerfile"))


def _looks_like_dockerfile_content(content: str) -> bool:
    for line in content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        return bool(re.match(r"^(FROM|ARG)\b", stripped, re.I)) and bool(re.search(r"^\s*FROM\s+\S+", content, re.I | re.M))
    return False


def _looks_like_compose_content(content: str) -> bool:
    if re.search(r"^\s*(apiVersion|kind)\s*:", content, re.M):          # manifeste Kubernetes, pas un compose
        return False
    return bool(re.search(r"^services\s*:", content, re.M)) and bool(re.search(r"^\s+(image|build)\s*:", content, re.M))


def classify_file(path: Path) -> Optional[tuple[str, str]]:
    """(type, raison) ou None. La raison ('name' / 'content') est conservee pour la tracabilite."""
    name, suffix = path.name.lower(), path.suffix.lower()
    if _dockerfile_name_match(name):
        return "dockerfile", "name"
    if _COMPOSE_NAME_RE.match(name):
        return "docker-compose", "name"
    try:
        if path.stat().st_size > MAX_SNIFF_BYTES:
            return None
    except OSError:
        return None
    if suffix in (".yml", ".yaml"):
        return ("docker-compose", "content") if _looks_like_compose_content(_read_head(path)) else None
    if suffix in _DOCKERFILE_SNIFF_SUFFIXES and _looks_like_dockerfile_content(_read_head(path)):
        return "dockerfile", "content"
    return None


# --------------------------------------------------------------------------- #
# Construction des artefacts
# --------------------------------------------------------------------------- #
def _rel(path: Path, root: Path) -> str:
    try:
        return os.path.relpath(path, root).replace("\\", "/")
    except ValueError:                      # autre lecteur Windows
        return str(path).replace("\\", "/")


def _file_artifact(path: Path, kind: str, reason: str, root: Path, available, env, used_by=(), extra=None):
    resolved = path.resolve()
    warnings: list[str] = []
    info: Optional[ComposeInfo] = None
    if kind == "dockerfile":
        meta = inspect_dockerfile(_read_text(resolved))
        if not meta["stages"]:
            warnings.append("Aucune instruction FROM : Dockerfile invalide ou incomplet")
    else:
        info = parse_compose(resolved, root, env)
        meta, warnings = info.metadata(), list(info.warnings)
    meta.update(extra or {})
    scanners, unavailable = select_scanners(kind, available)
    art = DetectedArtifact(target=str(resolved), artifact_type=kind, is_path=True, scanners=scanners,  # type: ignore[arg-type]
                           detected_by=reason, project_root=str(root), rel_path=_rel(resolved, root),
                           unavailable_scanners=unavailable, used_by=tuple(used_by), warnings=tuple(warnings),
                           metadata=meta)
    return art, info


def _image_artifact(ref: ImageRef, reason: str, available, used_by=(), root: str = "", local: Optional[bool] = None):
    scanners, unavailable = select_scanners("image", available)
    meta = {} if local is None else {"present_locally": local}
    return DetectedArtifact(target=ref.raw, artifact_type="image", is_path=False, scanners=scanners, detected_by=reason,
                            project_root=root, rel_path=ref.raw, unavailable_scanners=unavailable,
                            used_by=tuple(used_by), image=ref, metadata=meta)


def _key(a: DetectedArtifact):
    return ("image", a.target) if a.artifact_type == "image" else ("file", os.path.normcase(a.target))


def _merge(store: dict, art: DetectedArtifact) -> None:
    k = _key(art)
    old = store.get(k)
    if old is None:
        store[k] = art
        return
    store[k] = replace(old, used_by=tuple(dict.fromkeys(old.used_by + art.used_by)),
                       warnings=tuple(dict.fromkeys(old.warnings + art.warnings)),
                       metadata={**art.metadata, **old.metadata})


def _warn(store: dict, art: DetectedArtifact, message: str) -> None:
    """Attache un avertissement a l'artefact (version courante du store) plutot qu'au projet."""
    cur = store.get(_key(art), art)
    if message not in cur.warnings:
        store[_key(art)] = replace(cur, warnings=cur.warnings + (message,))


def _walk(root: Path, exclude: Iterable[str], warnings: list[str]) -> Iterable[Path]:
    patterns = list(exclude)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = _rel(Path(dirpath), root)
        join = (lambda n: n) if rel_dir == "." else (lambda n: f"{rel_dir}/{n}")
        dirnames[:] = sorted(
            d for d in dirnames
            if d.lower() not in SKIP_DIRS and not (Path(dirpath) / d / "pyvenv.cfg").exists()
            and not any(fnmatch.fnmatch(join(d), p) for p in patterns))
        for fn in sorted(filenames):
            rel = join(fn)
            if any(fnmatch.fnmatch(rel, p) for p in patterns):
                continue
            count += 1
            if count > MAX_FILES:
                warnings.append(f"Parcours interrompu apres {MAX_FILES} fichiers")
                return
            yield Path(dirpath) / fn


def _assemble(files, root: Path, follow_compose: bool, env, available, check_local: bool):
    store: dict = {}
    warnings: list[str] = []
    infos: dict = {}
    queue: list[tuple[Path, int]] = []
    for path, kind, reason in files:
        art, info = _file_artifact(path, kind, reason, root, available, env)
        _merge(store, art)
        if info is not None:
            infos[os.path.normcase(art.target)] = (art, info)
            queue.append((Path(art.target), 0))
    if not follow_compose:
        return list(store.values()), warnings

    seen = {os.path.normcase(str(p)) for p, _ in queue}
    while queue:
        cpath, depth = queue.pop(0)
        art, info = infos[os.path.normcase(str(cpath))]
        for inc in info.includes:
            ninc = os.path.normcase(str(inc))
            if ninc in seen:
                continue
            seen.add(ninc)
            if depth + 1 > MAX_COMPOSE_DEPTH:
                _warn(store, art, f"include trop profond ignore : {inc}")
            elif inc.is_file():
                a2, i2 = _file_artifact(inc, "docker-compose", "compose-include", root, available, env,
                                        used_by=(f"{art.rel_path}::include",))
                _merge(store, a2)
                infos[os.path.normcase(a2.target)] = (a2, i2)
                queue.append((inc, depth + 1))
            else:
                _warn(store, art, f"fichier inclus introuvable ({inc})")
        for svc, s in info.services.items():
            tag = f"{art.rel_path}::{svc}"
            b = s.get("build")
            if b and b.get("dockerfile_exists"):
                extra = {"build_context": b["context"], "build_target": b["target"], "build_arg_names": b["arg_names"],
                         "built_image_tag": s.get("image")}
                a3, _ = _file_artifact(Path(b["dockerfile"]), "dockerfile", "compose-build", root, available, env,
                                       used_by=(tag,), extra=extra)
                _merge(store, a3)
            elif not b and s.get("image"):
                ref = parse_image_ref(s["image"])
                if ref is None:
                    _warn(store, art, f"service '{svc}' : reference d'image invalide ({s['image']})")
                    continue
                local = local_image_exists(ref.raw) if check_local else None
                _merge(store, _image_artifact(ref, "compose-image", available, (tag,), str(root), local))
    return list(store.values()), warnings


def _sorted(arts: Iterable[DetectedArtifact]) -> tuple[DetectedArtifact, ...]:
    return tuple(sorted(arts, key=lambda a: (TYPE_ORDER.get(a.artifact_type, 9), a.rel_path.lower())))


# --------------------------------------------------------------------------- #
# API publique
# --------------------------------------------------------------------------- #
def detect_project(root: str | Path, *, follow_compose: bool = True, exclude: Iterable[str] = (),
                   env: Optional[Mapping[str, str]] = None, available: Optional[Iterable[str]] = None,
                   check_local: bool = False) -> ProjectDetection:
    """Parcourt un projet et retourne tous les artefacts Docker (compose deplie : Dockerfiles + images)."""
    rootp = Path(root).resolve()
    if not rootp.is_dir():
        raise NotADirectoryError(str(rootp))
    warnings: list[str] = []
    files = [(p, *kr) for p in _walk(rootp, exclude, warnings) if (kr := classify_file(p))]
    arts, w2 = _assemble(files, rootp, follow_compose, env, available, check_local)
    return ProjectDetection(str(rootp), _sorted(arts), tuple(warnings + w2))


def detect(target: str | Path, *, assume_image: bool = False, **kwargs) -> list[DetectedArtifact]:
    """Point d'entree unifie : dossier -> projet ; fichier -> artefact (+ artefacts lies) ; sinon image."""
    p = Path(str(target).strip())
    if p.is_dir():
        return list(detect_project(p, **kwargs).artifacts)
    if p.is_file():
        kind = classify_file(p)
        if not kind:
            return []
        follow, env = kwargs.get("follow_compose", True), kwargs.get("env")
        arts, _ = _assemble([(p, *kind)], p.resolve().parent, follow, env, kwargs.get("available"),
                            kwargs.get("check_local", False))
        return list(_sorted(arts))
    art = detect_artifact(str(target), assume_image=assume_image, available=kwargs.get("available"),
                          check_local=kwargs.get("check_local", False))
    return [art] if art else []


def detect_artifacts(target: str | Path, **kwargs) -> list[DetectedArtifact]:
    """Alias de detect() : retourne TOUJOURS une liste (vide si rien n'est reconnu)."""
    return detect(target, **kwargs)


def detect_artifact(target: str | Path, *, assume_image: bool = False, check_local: bool = False,
                    env: Optional[Mapping[str, str]] = None,
                    available: Optional[Iterable[str]] = None) -> DetectedArtifact | None:
    """
    Identifie UN artefact Docker (fichier Dockerfile / compose, ou reference d'image) et ses scanners.
    Retourne None si non reconnu. Pour un dossier ou pour deplier un compose, utiliser detect_project()/detect().

    assume_image : accepte aussi une reference sans tag (`nginx`) ; check_local : accepte un nom present dans le daemon.
    """
    raw_str = str(target).strip()
    path = Path(raw_str)
    if path.is_file():
        kind = classify_file(path)
        if not kind:
            return None
        return _file_artifact(path, kind[0], kind[1], path.resolve().parent, available, env)[0]
    if path.exists():                                  # dossier : pas un artefact unique
        return None
    ref = parse_image_ref(raw_str, require_tag_or_digest=not assume_image)
    if ref is not None:
        return _image_artifact(ref, "ref-syntax", available)
    if check_local:
        bare = parse_image_ref(raw_str)
        if bare is not None and local_image_exists(bare.raw):
            return _image_artifact(bare, "local-image", available, local=True)
    return None


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(prog="python -m scanners.detector",
                                 description="Detecte les artefacts Docker d'un fichier, d'un dossier ou d'une image.")
    ap.add_argument("target", help="Dockerfile, compose, dossier de projet ou reference d'image")
    ap.add_argument("--available-only", action="store_true", help="ne garder que les scanners installes")
    ap.add_argument("--no-follow", action="store_true", help="ne pas deplier les compose (build/image/include)")
    ap.add_argument("--exclude", action="append", default=[], help="motif glob a ignorer (repetable)")
    ap.add_argument("--assume-image", action="store_true", help="accepter une image sans tag")
    ap.add_argument("--check-local", action="store_true", help="verifier l'existence locale des images (docker)")
    a = ap.parse_args()

    avail = installed_scanners() if a.available_only else None
    opts = dict(available=avail, check_local=a.check_local)
    if Path(a.target).is_dir():
        out = detect_project(a.target, follow_compose=not a.no_follow, exclude=a.exclude, **opts).to_dict()
    else:
        arts = detect(a.target, assume_image=a.assume_image, follow_compose=not a.no_follow, **opts)
        out = {"target": a.target, "detected": bool(arts), "artifacts": [x.to_dict() for x in arts]}
    print(json.dumps(out, indent=2, ensure_ascii=False))
    raise SystemExit(0 if (out.get("artifacts")) else 2)
