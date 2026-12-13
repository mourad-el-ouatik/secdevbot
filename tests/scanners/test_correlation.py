# tests/test_correlation.py
import json
from pathlib import Path

import pytest

import orchestrator as orch
from correlation import deduplicator as dd
from correlation.layer_mapper import (attribute_image_layers, correlate_dockerfile_findings, correlate_image_findings,
                                      make_anchor_resolver, normalize_created_by, parse_dockerfile_text)
from correlation.sarif_adapter import SarifParseError, parse_sarif_text
from correlation.sarif_writer import correlated_to_sarif
from correlation.taxonomy import canon_rule_id, topic_for
from correlation.trivy_json_adapter import ImageMetadata, parse_trivy_json_text
from scanners.base import ScannerExecutionResult

DF = """FROM alpine:3.19
RUN apk add --no-cache curl openssl
COPY app.py /app/app.py
RUN pip install flask==2.0.1 \\
    && rm -rf /root/.cache
USER 1000
"""


def sarif(tool, results, rules=None):
    return json.dumps({"version": "2.1.0", "runs": [{"tool": {"driver": {"name": tool, "rules": rules or []}},
                                                     "results": results}]})


def res(rule, line, level="warning", msg="m", end=None):
    return {"ruleId": rule, "level": level, "message": {"text": msg}, "locations": [{"physicalLocation": {
        "artifactLocation": {"uri": "Dockerfile"}, "region": {"startLine": line, "endLine": end or line}}}]}


# ------------------------------------------------------------------ taxonomie
def test_canon_rule_id():
    assert {canon_rule_id(x) for x in ("AVD-DS-0002", "DS002", "ds-0002")} == {"DS2"}
    assert canon_rule_id("DL3002") == "DL3002" and canon_rule_id("CKV_DOCKER_8") == "CKV_DOCKER_8"
    assert canon_rule_id("DKL-DI-0006") == "DKL-DI6"


def test_same_topic_across_scanners():
    ids = [("hadolint", "DL3007"), ("trivy", "DS-0001"), ("checkov", "CKV_DOCKER_7"), ("dockle", "DKL-DI-0006")]
    assert {topic_for(s, r) for s, r in ids} == {"unpinned_latest_tag"}
    assert topic_for("kics", "uuid", "Privileged Containers Enabled") == "compose_privileged"
    assert topic_for("checkov", "CKV_DOCKER_999").startswith("rule:checkov:")      # inconnu : jamais fusionne par hasard


# ------------------------------------------------------------------ SARIF
def test_invalid_sarif_raises_not_empty():
    for bad in ("", "{oops", "[]", '{"runs": 3}'):
        with pytest.raises(SarifParseError):
            parse_sarif_text(bad, "t")


def test_checkov_severity_not_inflated_to_high():
    """Checkov met 'error' partout : la severite vient de la taxonomie, pas du niveau SARIF."""
    f = parse_sarif_text(sarif("Checkov", [res("CKV_DOCKER_2", 1, "error")]), "t")[0]
    assert f.topic == "missing_healthcheck" and f.severity == "LOW"
    f = parse_sarif_text(sarif("Checkov", [res("CKV_DOCKER_8", 1, "error")]), "t")[0]
    assert f.severity == "HIGH"


def test_trivy_native_severity_and_pkg_fields():
    rules = [{"id": "CVE-2024-0001", "properties": {"tags": ["vulnerability", "HIGH"], "security-severity": "5.0"}}]
    msg = "Package: openssl\nInstalled Version: 3.0.1\nVulnerability CVE-2024-0001\nFixed Version: 3.0.9"
    f = parse_sarif_text(sarif("Trivy", [res("CVE-2024-0001", 1, "error", msg)], rules), "t")[0]
    assert f.severity == "HIGH" and f.topic == "cve_vulnerability"
    assert (f.pkg_name, f.installed_version, f.fixed_version) == ("openssl", "3.0.1", "3.0.9")


def test_secrets_floor_high_and_suppressed_skipped():
    f = parse_sarif_text(sarif("Hadolint", [res("CIS-DI-0010", 1, "note")]), "t")[0]
    assert f.severity == "HIGH"
    r = res("DL3007", 1)
    r["suppressions"] = [{"kind": "inSource"}]
    assert parse_sarif_text(sarif("Hadolint", [r]), "t") == []


# ------------------------------------------------------------------ deduplication
def nf(scanner, rule, line, sev="MEDIUM", **kw):
    from correlation.sarif_adapter import NormalizedFinding
    return NormalizedFinding(scanner, rule, rule, sev, "warning", kw.pop("message", rule), "/p/Dockerfile", "Dockerfile",
                             line, kw.pop("end", line), topic=topic_for(scanner, rule, "", ""), **kw)


def test_dedup_merges_scanners_and_ids_are_stable():
    raw = [nf("hadolint", "DL3002", 6, "MEDIUM"), nf("trivy", "DS-0002", 1, "HIGH"), nf("checkov", "CKV_DOCKER_8", 6, "HIGH")]
    a, b = dd.deduplicate_findings(raw), dd.deduplicate_findings(list(reversed(raw)))
    assert len(a) == 1 and a[0].severity == "HIGH" and sorted(a[0].scanners) == ["checkov", "hadolint", "trivy"]
    assert a[0].finding_id == b[0].finding_id and a[0].finding_id.startswith("F-")
    assert a[0].severity_by_scanner["hadolint"] == "MEDIUM"


def test_dedup_line_scope_and_multiline_run():
    ins = parse_dockerfile_text(DF)
    raw = [nf("hadolint", "DL3013", 4), nf("trivy", "DL3013", 5)]       # lignes differentes, MEME instruction
    assert len(dd.deduplicate_findings(raw)) == 2
    assert len(dd.deduplicate_findings(raw, anchor_resolver=make_anchor_resolver(ins))) == 1


def test_cve_key_includes_package():
    def cve(pkg):
        return nf("trivy", "CVE-2024-1", None, pkg_name=pkg, installed_version="1", cve_ids=["CVE-2024-1"])
    assert len(dd.deduplicate_findings([cve("a"), cve("b"), cve("a")])) == 2
    s = dd.summarize_findings(dd.deduplicate_findings([cve("a")]))
    assert s["total_deduplicated"] == 1 and "by_topic" in s


# ------------------------------------------------------------------ correlation Dockerfile
def test_dockerfile_correlation_confidence():
    ins = parse_dockerfile_text(DF)
    ded = dd.deduplicate_findings([nf("hadolint", "DL3013", 4, end=5), nf("hadolint", "DL3002", 6),
                                   nf("trivy", "DS-0026", 1, end=6)])
    by = {c.topic: c for c in correlate_dockerfile_findings(ded, Path("x"), ins)}
    assert by["pip_pin_version"].instruction == "RUN" and by["pip_pin_version"].confidence == "HIGH"
    assert by["root_user"].instruction == "USER" and by["root_user"].confidence == "HIGH"       # meme ligne, un scanner
    hc = by["missing_healthcheck"]
    assert hc.confidence == "MEDIUM" and hc.instruction == "USER"       # absence : ancre deduite, jamais HIGH
    assert len({c.fingerprint for c in by.values()}) == 3


def test_fingerprint_survives_line_shift():
    a = correlate_dockerfile_findings(dd.deduplicate_findings([nf("hadolint", "DL3013", 4)]), Path("x"),
                                      parse_dockerfile_text(DF))[0]
    shifted = parse_dockerfile_text("# commentaire\n# autre\n" + DF)
    b = correlate_dockerfile_findings(dd.deduplicate_findings([nf("hadolint", "DL3013", 6)]), Path("x"), shifted)[0]
    assert a.start_line != b.start_line and a.fingerprint == b.fingerprint


# ------------------------------------------------------------------ correlation image
def hist(*items):
    return [{"created_by": c, "empty_layer": e} for c, e in items]


BUILDKIT = hist(("ADD alpine-minirootfs-3.19.1.tar.gz / # buildkit", False), ('CMD ["/bin/sh"]', True),
                ("RUN /bin/sh -c apk add --no-cache curl openssl # buildkit", False),
                ("COPY app.py /app/app.py # buildkit", False), ("ENV X=1", True),
                ("RUN /bin/sh -c pip install flask==2.0.1     && rm -rf /root/.cache # buildkit", False))


def test_normalize_created_by():
    assert normalize_created_by("/bin/sh -c #(nop) COPY file:abc in /app/ ") == ("COPY", "file:abc in /app/")
    assert normalize_created_by("|1 V=2 /bin/sh -c apk add curl") == ("RUN", "apk add curl")
    assert normalize_created_by("RUN /bin/sh -c apk add curl # buildkit") == ("RUN", "apk add curl")


def test_layer_attribution_buildkit():
    meta = ImageMetadata(diff_ids=["base", "apk", "copy", "pip"], history=BUILDKIT)
    att = attribute_image_layers(meta, parse_dockerfile_text(DF))
    assert att["base"].origin == "base_image" and att["base"].instruction == "FROM" and att["base"].confidence == "MEDIUM"
    assert (att["apk"].instruction, att["apk"].start_line, att["apk"].confidence) == ("RUN", 2, "HIGH")
    assert (att["copy"].instruction, att["copy"].confidence) == ("COPY", "HIGH")
    assert (att["pip"].start_line, att["pip"].end_line) == (4, 5)


def test_layer_attribution_legacy_and_missing_history():
    legacy = hist(("/bin/sh -c #(nop) ADD file:abc in / ", False), ("|1 V=2 /bin/sh -c apk add --no-cache curl openssl", False),
                  ("/bin/sh -c #(nop) COPY file:def in /app/app.py ", False))
    att = attribute_image_layers(ImageMetadata(diff_ids=["a", "b", "c"], history=legacy), parse_dockerfile_text(DF))
    assert [att[k].origin for k in "abc"] == ["base_image", "build_layer", "build_layer"]
    unknown = attribute_image_layers(ImageMetadata(diff_ids=["x", "y"], history=[]), parse_dockerfile_text(DF))
    assert {a.confidence for a in unknown.values()} == {"LOW"}                       # jamais de HIGH sans preuve


TRIVY_JSON = json.dumps({"SchemaVersion": 2, "Metadata": {"ImageID": "sha256:1", "RepoTags": ["demo:1"],
    "DiffIDs": ["base", "apk"], "ImageConfig": {"history": BUILDKIT[:3]}},
    "Results": [{"Target": "demo:1 (alpine 3.19)", "Class": "os-pkgs", "Type": "alpine", "Vulnerabilities": [
        {"VulnerabilityID": "CVE-2024-9", "PkgName": "openssl", "InstalledVersion": "3.1.0", "FixedVersion": "3.1.5",
         "Severity": "HIGH", "Title": "bug", "Layer": {"DiffID": "apk"}, "CweIDs": ["CWE-787"]},
        {"VulnerabilityID": "CVE-2024-8", "PkgName": "musl", "InstalledVersion": "1.2", "Severity": "LOW",
         "Layer": {"DiffID": "base"}}]}]})


def test_trivy_json_to_dockerfile_instruction():
    findings, meta = parse_trivy_json_text(TRIVY_JSON, "demo:1")
    assert meta.diff_ids == ["base", "apk"] and findings[0].fixed_version == "3.1.5" and findings[0].cwe_ids == ["CWE-787"]
    out = {c.pkg_name: c for c in correlate_image_findings(dd.deduplicate_findings(findings), meta,
                                                           parse_dockerfile_text(DF))}
    o = out["openssl"]
    assert (o.instruction, o.start_line, o.confidence, o.origin) == ("RUN", 2, "HIGH", "build_layer")
    assert "3.1.5" in o.remediation_hint and "apk add" in o.remediation_hint
    m = out["musl"]
    assert (m.instruction, m.origin, m.confidence) == ("FROM", "base_image", "MEDIUM") and "image de base" in m.remediation_hint


def test_image_without_layer_info_is_low():
    findings, meta = parse_trivy_json_text(TRIVY_JSON.replace('"Layer": {"DiffID": "apk"}', '"Layer": {}'), "demo:1")
    c = correlate_image_findings(dd.deduplicate_findings(findings), meta)[0]
    assert c.confidence == "LOW" and c.origin == "unknown"


def test_trivy_json_rejects_non_trivy():
    with pytest.raises(SarifParseError):
        parse_trivy_json_text('{"foo": 1}', "t")


# ------------------------------------------------------------------ pipeline (runners simules)
def test_pipeline_end_to_end_with_fake_runners(tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "Dockerfile").write_text("FROM ubuntu:latest\nRUN apt-get update\n")
    reports = {"hadolint": sarif("Hadolint", [res("DL3007", 1)]), "checkov": "{broken"}

    def fake(name):
        def run(artifact, workdir, timeout_s=0):
            if name == "trivy":
                return ScannerExecutionResult(name, artifact.target, artifact.artifact_type, "error", error="FATAL db")
            d = Path(workdir)
            d.mkdir(parents=True, exist_ok=True)
            f = d / f"{name}.sarif"
            f.write_text(reports[name])
            return ScannerExecutionResult(name, artifact.target, artifact.artifact_type, "ok", report_files=[f])
        return run

    for n in ("hadolint", "checkov", "trivy"):
        monkeypatch.setitem(orch.RUNNERS, n, fake(n))
    rep = orch.run_analysis_pipeline(str(proj), tmp_path / "out")
    art = rep.artifacts[0]
    st = {e.scanner: e.status for e in art.executions}
    assert st == {"hadolint": "ok", "checkov": "parse_error", "trivy": "error"}          # echec jamais masque
    assert len(art.correlated_findings) == 1 and art.correlated_findings[0].instruction == "FROM"
    gaps = {(g["scanner"], g["status"]) for g in rep.global_summary["coverage_gaps"]}
    assert gaps == {("checkov", "parse_error"), ("trivy", "error")} and rep.global_summary["analysis_complete"] is False
    data = json.loads((tmp_path / "out" / "project_report.json").read_text(encoding="utf-8"))
    assert data["artifacts"][0]["correlated_findings"][0]["confidence"] == "HIGH"
    s = json.loads((tmp_path / "out" / "report.sarif").read_text(encoding="utf-8"))
    assert s["version"] == "2.1.0" and s["runs"][0]["results"][0]["properties"]["confidence"] == "HIGH"
    assert orch.main([str(proj), "--out", str(tmp_path / "o2"), "--fail-on", "MEDIUM", "--only", "hadolint"]) == 1
    assert orch.main([str(proj), "--out", str(tmp_path / "o3"), "--only", "hadolint", "--strict"]) == 0
    assert orch.main([str(tmp_path / "vide"), "--out", str(tmp_path / "o4")]) == 2


def test_sarif_writer_roundtrip():
    c = correlate_dockerfile_findings(dd.deduplicate_findings([nf("hadolint", "DL3007", 1)]), Path("x"),
                                      parse_dockerfile_text(DF))
    out = correlated_to_sarif(c)
    assert out["runs"][0]["results"][0]["ruleId"] == "unpinned_latest_tag"
