# tests/test_base_runners.py
import json
import sys
from pathlib import Path

import pytest

from scanners import base
from scanners.base import ScanTask, execute_command
from scanners.detector import detect_artifact
from scanners.checkov_runner import run_checkov
from scanners.kics_runner import run_kics
from scanners.trivy_runner import build_trivy_argv, run_trivy

PY = sys.executable


def task(tmp_path, scanner="fake", timeout=20, optional=False, atype="dockerfile", is_path=True, target="x"):
    return ScanTask(scanner, target, atype, is_path, tmp_path, timeout, optional)


def test_ok_with_valid_report(tmp_path):
    code = "import json;json.dump({'runs':[]},open('r.sarif','w'))"
    r = execute_command(task(tmp_path), [PY, "-c", code], report_globs=("*.sarif",))
    assert r.status == "ok" and len(r.report_files) == 1 and r.command[0] == PY


def test_nonzero_without_report_is_error_not_clean(tmp_path):
    """Regression : un scanner qui plante (rc=1, aucun rapport) ne doit JAMAIS etre lu comme 'aucune vulnerabilite'."""
    r = execute_command(task(tmp_path), [PY, "-c", "import sys;print('FATAL boom',file=sys.stderr);sys.exit(1)"])
    assert r.status == "error" and "FATAL boom" in r.error


def test_zero_without_report_is_no_output(tmp_path):
    r = execute_command(task(tmp_path), [PY, "-c", "pass"])
    assert r.status == "no_output" and "NON fiable" in r.error


def test_corrupt_report_is_rejected(tmp_path):
    r = execute_command(task(tmp_path), [PY, "-c", "open('r.sarif','w').write('{not json')"], report_globs=("*.sarif",))
    assert r.status == "no_output" and not r.report_files


def test_timeout_kills_process(tmp_path):
    r = execute_command(task(tmp_path, timeout=1), [PY, "-c", "import time;time.sleep(30)"])
    assert r.status == "timeout" and r.duration_s < 10


def test_missing_executable(tmp_path):
    assert execute_command(task(tmp_path), ["definitely-not-installed-xyz"]).status == "not_installed"
    assert execute_command(task(tmp_path, optional=True), ["definitely-not-installed-xyz"]).status == "skipped"


def test_stage_files_and_run_dir_placeholder(tmp_path):
    src = tmp_path / "Dockerfile-dev"
    src.write_text("FROM alpine:3.19\n")
    code = ("import json,os,sys;assert os.path.exists('Dockerfile');"
            "json.dump({'dir':sys.argv[1]},open('r.json','w'))")
    r = execute_command(task(tmp_path), [PY, "-c", code, "{RUN_DIR}"], stage_files={"Dockerfile": src},
                        report_globs=("r.json",))
    assert r.status == "ok"
    assert json.loads(r.report_files[0].read_text())["dir"] == str(r.report_files[0].parent.resolve())


def test_capture_stdout(tmp_path):
    r = execute_command(task(tmp_path), [PY, "-c", "print('{\"runs\": []}')"], capture_stdout_as="o.sarif",
                        report_globs=("o.sarif",))
    assert r.status == "ok"


# ------------------------------------------------------------------ runners
def test_checkov_refuses_compose_and_images(tmp_path):
    for atype, is_path in (("docker-compose", True), ("image", False)):
        r = run_checkov(task(tmp_path, "checkov", atype=atype, is_path=is_path))
        assert r.status == "skipped"
    assert "KICS" in run_checkov(task(tmp_path, "checkov", atype="docker-compose")).error


def test_trivy_refuses_compose(tmp_path):
    assert run_trivy(task(tmp_path, "trivy", atype="docker-compose")).status == "skipped"


def test_trivy_argv_by_type(tmp_path):
    img = build_trivy_argv(task(tmp_path, "trivy", atype="image", is_path=False, target="nginx:1.25"))
    assert img[:2] == ["trivy", "image"] and "json" in img and img[-1] == "nginx:1.25"
    cfg = build_trivy_argv(task(tmp_path, "trivy"))
    assert cfg[:2] == ["trivy", "config"] and cfg[-1] == "Dockerfile" and "sarif" in cfg


def test_kics_only_compose(tmp_path):
    assert run_kics(task(tmp_path, "kics")).status == "skipped"
    assert run_kics(task(tmp_path, "kics", atype="docker-compose", target=str(tmp_path / "nope.yml"))).status == "error"


@pytest.mark.skipif(not base.resolve_executable("hadolint"), reason="hadolint non installe")
def test_real_hadolint_any_dockerfile_name(tmp_path):
    from scanners.hadolint_runner import scan_dockerfile_with_hadolint
    df = tmp_path / "Dockerfile-prod"
    df.write_text("FROM ubuntu:latest\nRUN apt-get update\n")
    r = scan_dockerfile_with_hadolint(detect_artifact(df), tmp_path / "w")
    assert r.status == "ok" and r.scanner_version
    assert len(json.loads(r.report_files[0].read_text())["runs"][0]["results"]) >= 2
