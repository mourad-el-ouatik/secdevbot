import csv
import gzip
import json
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

CACHE = Path(".secdevbot/cache")
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}

def fetch(url: str, name: str) -> Path:
    path = CACHE / name
    if path.exists() and time.time() - path.stat().st_mtime < 86400:
        return path
    CACHE.mkdir(parents=True, exist_ok=True)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "SecDevBot"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
        tmp = path.with_suffix(".tmp")
        tmp.write_bytes(data)
        tmp.replace(path)
    except OSError as e:
        if not path.exists():
            raise
        print(f"Attention : {name} non actualisé ({e})", file=sys.stderr)
    return path

def scan_image(image: str) -> list[dict]:
    if image.startswith("-"):
        raise ValueError("Nom d'image invalide.")
    p = subprocess.run(["trivy", "image", "--scanners", "vuln", "--format", "json",
                        "--quiet", image], capture_output=True, text=True, timeout=900)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[-500:])
    found = {}
    for result in json.loads(p.stdout).get("Results", []):
        for v in result.get("Vulnerabilities", []):
            found[(v["VulnerabilityID"], v["PkgName"])] = {
                "cve": v["VulnerabilityID"], "paquet": v["PkgName"],
                "version": v.get("InstalledVersion", ""),
                "corrige": v.get("FixedVersion", ""),
                "severite": v.get("Severity", "UNKNOWN")}
    return list(found.values())

def prioritize(vulns: list[dict]) -> list[dict]:
    kev_data = json.loads(fetch(KEV_URL, "kev.json").read_text(encoding="utf-8"))
    kev = {v["cveID"] for v in kev_data["vulnerabilities"]}
    with gzip.open(fetch(EPSS_URL, "epss.csv.gz"), "rt") as f:
        rows = csv.DictReader(line for line in f if not line.startswith("#"))
        epss = {r["cve"]: float(r["epss"]) for r in rows}
    for v in vulns:
        v["kev"] = v["cve"] in kev
        v["epss"] = epss.get(v["cve"])
    return sorted(vulns, key=lambda v: (v["kev"], v["epss"] or 0, RANK.get(v["severite"], 0)),
                  reverse=True)

if __name__ == "__main__":
    vulns = prioritize(scan_image(sys.argv[1]))
    print(f"{len(vulns)} vulnérabilités | KEV : {sum(v['kev'] for v in vulns)} | "
          f"avec correctif : {sum(bool(v['corrige']) for v in vulns)}\n")
    for v in vulns[:15]:
        score = "-" if v["epss"] is None else f"{v['epss']:.3f}"
        print(f"{'KEV' if v['kev'] else '   '} EPSS={score:6} {v['severite']:8} "
              f"{v['cve']:18} {v['paquet']:22} -> {v['corrige'] or 'pas de correctif'}")
