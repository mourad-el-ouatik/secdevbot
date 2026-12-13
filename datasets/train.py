import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

CAT = ["attackVector", "attackComplexity", "privilegesRequired", "userInteraction", "scope",
       "confidentialityImpact", "integrityImpact", "availabilityImpact", "cwe"]
FEATURES = CAT + ["cvss"]

df = pd.read_csv("datasets/raw/dataset.csv")
train, val, test = df[df.year <= 2022], df[df.year == 2023], df[df.year >= 2024]

def make(model):
    prep = ColumnTransformer(
        [("cat", OneHotEncoder(handle_unknown="infrequent_if_exist", min_frequency=20), CAT)],
        remainder="passthrough")
    return Pipeline([("prep", prep), ("model", model)])

def report(name, y, score):
    top = y.to_numpy()[score.argsort()[::-1]]
    print(f"{name:22} PR-AUC={average_precision_score(y, score):.3f}  "
          f"top100={top[:100].sum():3d}  rappel@1000={top[:1000].sum() / y.sum():.1%}")

models = {
    "logistique": LogisticRegression(max_iter=3000, class_weight="balanced"),
    "foret": RandomForestClassifier(n_estimators=300, min_samples_leaf=5,
                                    class_weight="balanced_subsample", n_jobs=-1, random_state=42),
}
print("=== Validation 2023 ===")
scores = {}
for name, m in models.items():
    p = make(m).fit(train[FEATURES], train.kev).predict_proba(val[FEATURES])[:, 1]
    scores[name] = average_precision_score(val.kev, p)
    report(name, val.kev, p)
best = max(scores, key=scores.get)

full = df[df.year <= 2023]
final = make(models[best]).fit(full[FEATURES], full.kev)
print(f"\n=== Test 2024-2025 ({len(test)} CVE, {test.kev.sum()} exploitées) ===")
report(f"Notre modèle ({best})", test.kev, final.predict_proba(test[FEATURES])[:, 1])
report("CVSS seul", test.kev, test.cvss.to_numpy())
report("EPSS (indicatif)", test.kev, test.epss.fillna(0).to_numpy())
print(f"Hasard : PR-AUC={test.kev.mean():.3f}")

joblib.dump(final, "datasets/raw/model.joblib")
