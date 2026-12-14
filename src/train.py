"""Train Random Forest and LightGBM on 2017 train data; evaluate on 2017 test data.

Target: Binary column (Benign = 0, Attack = 1). Inputs: the 76 feature columns.
Only 2017 data is used. 2018 is never touched here.

Usage: python src/train.py --seed 42
"""
import argparse
from pathlib import Path

import joblib
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score

p = argparse.ArgumentParser()
p.add_argument("--seed", type=int, default=42)
args = p.parse_args()

proc = Path("data/processed")
train = pd.read_parquet(proc / "train_2017.parquet")
test = pd.read_parquet(proc / "test_2017.parquet")

features = [c for c in train.columns if c not in ("Label", "Binary")]
assert len(features) == 76, len(features)
to_int = {"Benign": 0, "Attack": 1}
X_train, y_train = train[features], train["Binary"].map(to_int)
X_test, y_test = test[features], test["Binary"].map(to_int)

models = {
    "RandomForest": RandomForestClassifier(
        n_estimators=100, random_state=args.seed, n_jobs=-1),
    "LightGBM": LGBMClassifier(random_state=args.seed, verbose=-1),
}

Path("models").mkdir(exist_ok=True)
Path("results").mkdir(exist_ok=True)
lines = [f"seed={args.seed}  features={len(features)}  train={len(train)}  test={len(test)}",
         "Target: Binary (Benign=0, Attack=1). Test set = held-out 2017 split.", ""]

for name, model in models.items():
    model.fit(X_train, y_train)
    joblib.dump(model, Path("models") / f"{name}.joblib")
    pred = model.predict(X_test)

    lines += [f"===== {name} =====",
              f"macro-F1: {f1_score(y_test, pred, average='macro'):.4f}", "",
              classification_report(y_test, pred, target_names=["Benign", "Attack"],
                                    digits=4),
              "Confusion matrix (rows = true, columns = predicted):",
              "              pred Benign  pred Attack"]
    cm = confusion_matrix(y_test, pred)
    lines += [f"true Benign   {cm[0, 0]:>11}  {cm[0, 1]:>11}",
              f"true Attack   {cm[1, 0]:>11}  {cm[1, 1]:>11}", "",
              "Detection rate per original label (% predicted as Attack):"]
    res = pd.DataFrame({"Label": test["Label"].values, "pred": pred})
    for label, g in res.groupby("Label"):
        if label == "BENIGN":
            continue
        lines.append(f"  {label:<30} {100 * g['pred'].mean():6.2f}%  (n={len(g)})")
    fp = res.loc[res["Label"] == "BENIGN", "pred"].mean()
    lines += [f"  (BENIGN wrongly flagged as Attack: {100 * fp:.2f}%)", ""]

Path("results/results_2017.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
