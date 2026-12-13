import gzip
import re
import ijson
import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

RAW = "datasets/raw"
LEAK = re.compile(r"in the wild|actively exploited|been exploited|known exploited|"
                  r"exploitation (has been|was) (observed|detected|reported)|\bCISA\b|\bKEV\b", re.I)

df = pd.read_csv(f"{RAW}/dataset.csv")
wanted, text = set(df.cve), {}
for year in range(2019, 2026):
    with gzip.open(f"{RAW}/nvdcve-2.0-{year}.json.gz", "rb") as f:
        for item in ijson.items(f, "vulnerabilities.item", use_float=True):
            c = item["cve"]
            if c["id"] in wanted:
                d = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
                text[c["id"]] = " ".join(s for s in re.split(r"(?<=\.)\s+", d) if not LEAK.search(s))
    print(year, "lu")
df["description"] = df.cve.map(text).fillna("")

CAT = ["attackVector", "attackComplexity", "privilegesRequired", "userInteraction", "scope",
       "confidentialityImpact", "integrityImpact", "availabilityImpact", "cwe"]
FEATURES = CAT + ["cvss", "description"]

def make(c):
    prep = ColumnTransformer([
        ("cat", OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=20), CAT),
        ("txt", TfidfVectorizer(max_features=20000, min_df=5, ngram_range=(1, 2),
                                stop_words="english", sublinear_tf=True), "description")])
    return Pipeline([("prep", prep),
                     ("model", LogisticRegression(C=c, max_iter=3000, class_weight="balanced"))])

def report(name, y, score):
    top = y.to_numpy()[score.argsort()[::-1]]
    ap = average_precision_score(y, score)
    print(f"{name:14} PR-AUC={ap:.3f}  top100={top[:100].sum():3d}  "
          f"rappel@1000={top[:1000].sum() / y.sum():.1%}")
    return ap

train, val, test = df[df.year <= 2022], df[df.year == 2023], df[df.year >= 2024]
print("=== Validation 2023 ===")
scores = {c: report(f"C={c}", val.kev,
                    make(c).fit(train[FEATURES], train.kev).predict_proba(val[FEATURES])[:, 1])
          for c in (0.1, 1, 10)}
best = max(scores, key=scores.get)

full = df[df.year <= 2023]
final = make(best).fit(full[FEATURES], full.kev)
print("=== Test 2024-2025 ===")
report("Avec texte", test.kev, final.predict_proba(test[FEATURES])[:, 1])
joblib.dump(final, f"{RAW}/model_text.joblib")
