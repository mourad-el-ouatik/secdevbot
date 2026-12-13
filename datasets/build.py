import gzip
import json
import ijson
import pandas as pd

RAW = "datasets/raw"
KEYS = ["attackVector", "attackComplexity", "privilegesRequired", "userInteraction",
        "scope", "confidentialityImpact", "integrityImpact", "availabilityImpact"]

with open(f"{RAW}/kev.json") as f:
    kev = {v["cveID"] for v in json.load(f)["vulnerabilities"]}

rows = []
for year in range(2019, 2026):
    with gzip.open(f"{RAW}/nvdcve-2.0-{year}.json.gz", "rb") as f:
        for item in ijson.items(f, "vulnerabilities.item", use_float=True):
            cve = item["cve"]
            metrics = cve.get("metrics", {}).get("cvssMetricV31")
            if not metrics or cve.get("vulnStatus") == "Rejected":
                continue
            m = next((x for x in metrics if x.get("type") == "Primary"), metrics[0])["cvssData"]
            cwe = next((d["value"] for w in cve.get("weaknesses", [])
                        for d in w["description"] if d["value"].startswith("CWE-")), "inconnu")
            rows.append({"cve": cve["id"], "year": int(cve["id"].split("-")[1]),
                         "cvss": m["baseScore"], **{k: m[k] for k in KEYS},
                         "cwe": cwe, "kev": int(cve["id"] in kev)})
    print(year, "traité :", len(rows), "CVE au total")

df = pd.DataFrame(rows).drop_duplicates("cve")
epss = pd.read_csv(f"{RAW}/epss.csv.gz", comment="#")[["cve", "epss"]]
df = df.merge(epss, on="cve", how="left")
df.to_csv(f"{RAW}/dataset.csv", index=False)
print(f"\n{len(df)} CVE, dont {df.kev.sum()} exploitées ({df.kev.mean():.2%})")
print(df.groupby("year").kev.agg(["count", "sum"]))
