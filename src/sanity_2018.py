"""SANITY CHECK: train AND test on 2018. Not part of the main experiment.

This is an explicit, labelled exception to the "2018 is test-only" rule (see DECISIONS.md).
Purpose: check that the cleaned 2018 data is learnable on its own. If a model trained and
tested inside 2018 scores high, the 2018 data and column mapping are fine, and the
2017 -> 2018 failure is about the network difference, not a pipeline bug.
Nothing from here is used to choose features or settings for the main experiment.
Models are NOT saved, so they cannot be mixed up with the 2017 models in models/.

Usage: python src/sanity_2018.py --seed 42
"""
import argparse
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score
from sklearn.model_selection import train_test_split

p = argparse.ArgumentParser()
p.add_argument("--seed", type=int, default=42)
args = p.parse_args()

proc = Path("data/processed")
# Same 76 feature columns, same order, as the main experiment.
features = [c for c in pq.read_schema(proc / "train_2017.parquet").names
            if c not in ("Label", "Binary")]
assert len(features) == 76, len(features)
to_int = {"Benign": 0, "Attack": 1}

# Read in chunks (row groups) because memory is tight; features stored as float32.
pf = pq.ParquetFile(proc / "cleaned_2018.parquet")
parts = []
for i in range(pf.num_row_groups):
    g = pf.read_row_group(i, columns=features + ["Label", "Binary"]).to_pandas()
    if len(g) == 0:
        continue
    g[features] = g[features].astype("float32")
    parts.append(g)
df = pd.concat(parts, ignore_index=True)
del parts

# Stratified 70/30 split by original Label (keeps Slowhttptest in both halves).
train, test = train_test_split(df, test_size=0.30, random_state=args.seed,
                               stratify=df["Label"])
X_train, y_train = train[features], train["Binary"].map(to_int)
X_test, y_test = test[features], test["Binary"].map(to_int)

models = {
    "RandomForest": RandomForestClassifier(
        n_estimators=100, random_state=args.seed, n_jobs=-1),
    "LightGBM": LGBMClassifier(random_state=args.seed, verbose=-1),
}

lines = ["SANITY CHECK - trained and tested on 2018, not part of the main experiment", "",
         f"seed={args.seed}  features={len(features)}  train={len(train)}  test={len(test)}",
         "Data: cleaned + deduplicated 2018. Stratified 70/30 split by Label.",
         "Target: Binary (Benign=0, Attack=1).",
         f"Caveat: only {(df['Label'] == 'DoS Slowhttptest').sum()} unique Slowhttptest rows exist "
         f"({(train['Label'] == 'DoS Slowhttptest').sum()} train / "
         f"{(test['Label'] == 'DoS Slowhttptest').sum()} test), so its rate is noisy.",
         ""]

for name, model in models.items():
    model.fit(X_train, y_train)
    pred = model.predict(X_test)

    lines += [f"===== {name} (trained on 2018 train split, tested on 2018 test split) =====",
              f"macro-F1: {f1_score(y_test, pred, average='macro'):.4f}", "",
              classification_report(y_test, pred, target_names=["Benign", "Attack"],
                                    digits=4),
              "Confusion matrix (rows = true, columns = predicted):",
              "              pred Benign  pred Attack"]
    cm = confusion_matrix(y_test, pred, labels=[0, 1])
    lines += [f"true Benign   {cm[0, 0]:>11}  {cm[0, 1]:>11}",
              f"true Attack   {cm[1, 0]:>11}  {cm[1, 1]:>11}", "",
              "Detection rate per original label (% predicted as Attack):"]
    res = pd.DataFrame({"Label": test["Label"].values, "pred": pred})
    for label, grp in res.groupby("Label"):
        if label == "BENIGN":
            continue
        lines.append(f"  {label:<30} {100 * grp['pred'].mean():6.2f}%  (n={len(grp)})")
    fp = res.loc[res["Label"] == "BENIGN", "pred"].mean()
    lines += [f"  (BENIGN wrongly flagged as Attack: {100 * fp:.2f}%)", ""]

Path("results").mkdir(exist_ok=True)
Path("results/sanity_2018.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
