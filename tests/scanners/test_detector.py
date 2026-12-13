# tests/test_detector.py
import json
import os
from pathlib import Path

import pytest

from scanners import detector as d


def w(path: Path, text: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


DF = "FROM python:3.12-slim\nUSER app\nHEALTHCHECK CMD true\nEXPOSE 8000\n"


# ---------------------------------------------------------------- noms de fichiers
@pytest.mark.parametrize("name", ["Dockerfile", "dockerfile", "Containerfile", "Dockerfile.dev", "Dockerfile-prod",
                                  "Dockerfile_api", "api.dockerfile", "web.Containerfile"])
def test_dockerfile_names(tmp_path, name):
    r = d.detect_artifact(w(tmp_path / name, DF))
    assert r and r.artifact_type == "dockerfile" and r.detected_by == "name"
    assert r.scanners == ("hadolint", "checkov", "trivy")


@pytest.mark.parametrize("name", ["Dockerfile.md", "Dockerfile.py", "notes.txt", "composer.yml", "app.yaml"])
def test_not_artifacts(tmp_path, name):
    assert d.detect_artifact(w(tmp_path / name, "hello: world\n")) is None


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml",
                                  "docker-compose.override.yml", "docker-compose-prod.yml", "docker_compose.dev.yaml"])
def test_compose_names(tmp_path, name):
    r = d.detect_artifact(w(tmp_path / name, "services:\n  a:\n    image: nginx:1.25\n"))
    assert r and r.artifact_type == "docker-compose"


def test_content_sniffing(tmp_path):
    assert d.detect_artifact(w(tmp_path / "stack.yml", "services:\n  a:\n    image: x:1\n")).detected_by == "content"
    assert d.detect_artifact(w(tmp_path / "svc.yml", "apiVersion: v1\nkind: Service\nservices:\n  a:\n    image: x\n")) is None
    assert d.detect_artifact(w(tmp_path / "build", "# syntax=docker/dockerfile:1\nARG V=1\nFROM alpine:3.19\n")).artifact_type == "dockerfile"
    assert d.detect_artifact(w(tmp_path / "LICENSE", "MIT License\nFROM nowhere\n")) is None


def test_binary_and_missing(tmp_path):
    p = tmp_path / "Dockerfile.bin"
    p.write_bytes(b"\x00\x01\x02")
    r = d.detect_artifact(p)
    assert r and r.warnings                      # reconnu par son nom, signale comme invalide
    assert d.detect_artifact(tmp_path / "nope.txt") is None


# ---------------------------------------------------------------- references d'images
@pytest.mark.parametrize("ref", ["nginx:1.25", "library/nginx:latest", "ghcr.io/org/app:v1.2.3", "localhost:5000/app:1.0",
                                 "registry.example.com:8443/a/b/c:tag", "alpine@sha256:" + "a" * 64,
                                 "nginx:1.25@sha256:" + "b" * 64])
def test_valid_image_refs(ref):
    assert d.is_docker_image_ref(ref)
    assert d.parse_image_ref(ref).raw == ref


@pytest.mark.parametrize("ref", ["", "nginx", "Nginx:1", "./app:1", "../x:1", "C:\\app\\x", "C:/app/x:1", "a b:1",
                                 "-rf:1", "app:", "app@sha256:xyz", "/abs/path:1", "UPPER/case:1"])
def test_invalid_image_refs(ref):
    assert not d.is_docker_image_ref(ref)


def test_image_ref_fields():
    r = d.parse_image_ref("nginx")
    assert r.canonical == "docker.io/library/nginx" and r.uses_latest and not r.pinned_by_digest
    r = d.parse_image_ref("ghcr.io/o/a:1@sha256:" + "c" * 64)
    assert r.registry == "ghcr.io" and r.repository == "o/a" and r.tag == "1" and r.pinned_by_digest and not r.uses_latest


def test_bare_image_needs_assume(tmp_path):
    assert d.detect_artifact("nginx") is None
    a = d.detect_artifact("nginx", assume_image=True)
    assert a.artifact_type == "image" and a.scanners == ("trivy", "dockle") and a.is_path is False
    assert d.detect_artifact("nginx:1.25").image.tag == "1.25"


def test_existing_path_is_not_image(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    w(tmp_path / "app")
    assert d.detect_artifact("app", assume_image=True) is None


# ---------------------------------------------------------------- scanners disponibles
def test_available_filtering(tmp_path):
    a = d.detect_artifact("nginx:1", available={"trivy"})
    assert a.scanners == ("trivy",) and a.unavailable_scanners == ("dockle",)
    assert d.select_scanners("dockerfile", None) == (("hadolint", "checkov", "trivy"), ())


# ---------------------------------------------------------------- inspection Dockerfile
def test_inspect_multistage():
    txt = """# syntax=docker/dockerfile:1
ARG BASE=python:3.12
ARG TAG
FROM --platform=$BUILDPLATFORM ${BASE} AS build
RUN echo a \\
    # commentaire interne
    && echo b
FROM build AS test
FROM scratch
FROM ${UNKNOWN}/img:1 AS final
USER 1000:1000
EXPOSE 8080/tcp 9000
HEALTHCHECK --interval=5s CMD curl -f http://localhost/ || exit 1
"""
    m = d.inspect_dockerfile(txt)
    st = m["stages"]
    assert [s["name"] for s in st] == ["build", "test", None, "final"]
    assert st[0]["base_resolved"] == "python:3.12" and st[0]["base_image"]["tag"] == "3.12"
    assert st[1]["from_previous_stage"] and st[2]["scratch"]
    assert st[3]["base_image"] is None and "UNKNOWN" in m["unresolved_args"]
    assert m["final_user"] == "1000:1000" and m["final_stage_has_healthcheck"]
    assert m["final_stage_exposed_ports"] == ["8080/tcp", "9000"]
    assert len(m["base_images"]) == 1


def test_inspect_defaults_and_heredoc():
    m = d.inspect_dockerfile("FROM alpine:3.19\nRUN <<EOF\nFROM fake:1\nUSER evil\nEOF\nHEALTHCHECK NONE\n")
    assert m["stage_count"] == 1 and m["final_user"] == "root (implicite)" and not m["final_stage_has_healthcheck"]


def test_inspect_escape_directive():
    m = d.inspect_dockerfile("# escape=`\nFROM mcr.microsoft.com/windows/servercore:ltsc2022\nRUN dir `\n  && dir\nUSER ContainerUser\n")
    assert m["stage_count"] == 1 and m["final_user"] == "ContainerUser"


def test_inspect_invalid():
    assert d.inspect_dockerfile("hello world")["stages"] == []


# ---------------------------------------------------------------- interpolation
def test_interpolate():
    env = {"A": "1", "E": ""}
    assert d.interpolate("${A}-$A-$$", env) == ("1-1-$", [])
    assert d.interpolate("${X:-def}", env)[0] == "def"
    assert d.interpolate("${E:-def}", env)[0] == "def" and d.interpolate("${E-def}", env)[0] == ""
    assert d.interpolate("${A:+yes}", env)[0] == "yes"
    assert d.interpolate("${MISSING}", env) == ("${MISSING}", ["MISSING"])
    assert d.interpolate("${R:?must}", env)[1] == ["R"]


# ---------------------------------------------------------------- compose
COMPOSE = """
services:
  web:
    build:
      context: ./web
      dockerfile: Dockerfile.prod
      target: runtime
      args:
        TOKEN: supersecret
    image: myorg/web:1.0
  api:
    build: ./api
  db:
    image: postgres:${PG_VERSION:-16}
  cache:
    image: ${REG}/redis:7
  remote:
    build: https://github.com/org/repo.git
  inline:
    build:
      dockerfile_inline: |
        FROM alpine
  lost:
    build: ./missing
  outside:
    build: ../elsewhere
  weird:
    image: "NOT A REF"
"""


def make_project(tmp_path):
    w(tmp_path / "docker-compose.yml", COMPOSE)
    w(tmp_path / "web" / "Dockerfile.prod", DF)
    w(tmp_path / "api" / "Dockerfile", DF)
    return tmp_path


def test_compose_expansion(tmp_path):
    root = make_project(tmp_path)
    res = d.detect_project(root)
    by = {a.rel_path: a for a in res.artifacts}
    assert set(by) == {"api/Dockerfile", "web/Dockerfile.prod", "docker-compose.yml", "postgres:16"}
    web = by["web/Dockerfile.prod"]
    assert web.detected_by == "compose-build" or web.detected_by == "name"
    assert web.used_by == ("docker-compose.yml::web",)
    assert web.metadata["build_target"] == "runtime" and web.metadata["build_arg_names"] == ["TOKEN"]
    assert "supersecret" not in json.dumps(res.to_dict())          # aucune valeur d'arg n'est exportee
    assert by["postgres:16"].image.tag == "16" and by["postgres:16"].used_by == ("docker-compose.yml::db",)
    joined = " | ".join(by["docker-compose.yml"].warnings)
    for frag in ("REG", "distant", "dockerfile_inline", "introuvable", "hors du projet", "reference d'image invalide"):
        assert frag in joined
    assert res.by_type("image")[0].scanners == ("trivy", "dockle")


def test_dotenv_and_env_override(tmp_path):
    w(tmp_path / "docker-compose.yml", "services:\n  db:\n    image: postgres:${V}\n")
    w(tmp_path / ".env", "V=15\n")
    assert d.detect_project(tmp_path).by_type("image")[0].target == "postgres:15"
    assert d.detect_project(tmp_path, env={"V": "17"}).by_type("image")[0].target == "postgres:17"


def test_build_plus_image_is_not_pulled(tmp_path):
    w(tmp_path / "compose.yaml", "services:\n  a:\n    build: .\n    image: me/app:dev\n")
    w(tmp_path / "Dockerfile", DF)
    res = d.detect_project(tmp_path)
    assert not res.by_type("image")
    assert res.by_type("dockerfile")[0].metadata["built_image_tag"] == "me/app:dev"


def test_dedup_dockerfile_scanned_and_linked(tmp_path):
    w(tmp_path / "compose.yaml", "services:\n  a:\n    build: .\n  b:\n    build: .\n")
    w(tmp_path / "Dockerfile", DF)
    dfs = d.detect_project(tmp_path).by_type("dockerfile")
    assert len(dfs) == 1 and set(dfs[0].used_by) == {"compose.yaml::a", "compose.yaml::b"}


def test_invalid_yaml_compose_kept_with_warning(tmp_path):
    w(tmp_path / "docker-compose.yml", "services:\n  a: [unclosed\n")
    a = d.detect_project(tmp_path).by_type("docker-compose")[0]
    assert a.metadata["yaml_valid"] is False and any("invalide" in x for x in a.warnings)


def test_include_and_cycle(tmp_path):
    w(tmp_path / "docker-compose.yml", "include:\n  - infra/base.yml\nservices:\n  a:\n    image: x:1\n")
    w(tmp_path / "infra" / "base.yml", "include:\n  - ../docker-compose.yml\n  - missing.yml\nservices:\n  b:\n    image: y:2\n")
    res = d.detect_project(tmp_path)
    assert {a.rel_path for a in res.artifacts} == {"docker-compose.yml", "infra/base.yml", "x:1", "y:2"}
    assert any("introuvable" in x for a in res.artifacts for x in a.warnings)


def test_no_follow(tmp_path):
    root = make_project(tmp_path)
    res = d.detect_project(root, follow_compose=False)
    assert not res.by_type("image")


# ---------------------------------------------------------------- parcours projet
def test_walk_skips_and_excludes(tmp_path):
    w(tmp_path / "Dockerfile", DF)
    w(tmp_path / "node_modules" / "x" / "Dockerfile", DF)
    w(tmp_path / ".venv" / "Dockerfile", DF)
    w(tmp_path / "myenv" / "pyvenv.cfg", "home=/usr")
    w(tmp_path / "myenv" / "Dockerfile", DF)
    w(tmp_path / "tests" / "fixtures" / "Dockerfile", DF)
    w(tmp_path / ".github" / "Dockerfile.ci", DF)
    rels = {a.rel_path for a in d.detect_project(tmp_path).artifacts}
    assert rels == {"Dockerfile", "tests/fixtures/Dockerfile", ".github/Dockerfile.ci"}
    rels = {a.rel_path for a in d.detect_project(tmp_path, exclude=["tests/*"]).artifacts}
    assert "tests/fixtures/Dockerfile" not in rels and ".github/Dockerfile.ci" in rels


def test_detect_unified(tmp_path):
    root = make_project(tmp_path)
    assert len(d.detect(root)) == 4
    assert len(d.detect(root / "docker-compose.yml")) == 4        # compose deplie
    assert [a.artifact_type for a in d.detect("redis:7")] == ["image"]
    assert d.detect(tmp_path / "unknown.txt") == []


def test_not_a_directory():
    with pytest.raises(NotADirectoryError):
        d.detect_project("/definitely/not/here")


def test_backward_compat_constructor():
    a = d.DetectedArtifact("x", "dockerfile", True, ("hadolint",))
    assert a.to_dict()["scanners"] == ["hadolint"]
    hash(a)                                                          # frozen + metadata exclu du hash


def test_cli_json(tmp_path, capsys, monkeypatch):
    import runpy
    import sys
    root = make_project(tmp_path)
    monkeypatch.setattr(sys, "argv", ["detector", str(root)])
    with pytest.raises(SystemExit) as e:
        runpy.run_module("scanners.detector", run_name="__main__")
    assert e.value.code == 0
    assert json.loads(capsys.readouterr().out)["artifact_count"] == 4
