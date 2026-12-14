"""Test the saved 2017-trained models, unchanged, on cleaned 2018 data.

TEST ONLY: nothing here fits, tunes or scales anything on 2018. Models are loaded
from models/ as they were saved. No randomness, so no --seed is needed.

Usage: python src/test_2018.py
"""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.metrics import classification_report, confusion_matrix, f1_score

proc = Path("data/processed")
src = proc / "cleaned_2018.parquet"
# Same 76 feature columns, same order, as used for training.
features = [c for c in pq.read_schema(proc / "train_2017.parquet").names
            if c not in ("Label", "Binary")]
assert len(features) == 76
to_int = {"Benign": 0, "Attack": 1}

pf = pq.ParquetFile(src)
labels, truth = [], []
preds = {"RandomForest": [], "LightGBM": []}
models = {n: joblib.load(Path("models") / f"{n}.joblib") for n in preds}

# Read in chunks (row groups) because memory is tight on this machine.
for i in range(pf.num_row_groups):
    g = pf.read_row_group(i).to_pandas()
    if len(g) == 0:  # an empty chunk: nothing to predict
        continue
    labels.append(g["Label"].to_numpy())
    truth.append(g["Binary"].map(to_int).to_numpy())
    X = g[features]
    for name, m in models.items():
        preds[name].append(m.predict(X))
labels = np.concatenate(labels)
y = np.concatenate(truth)

lines = [f"Cleaned + deduplicated 2018 test data: {len(y)} rows "
         f"({(y == 0).sum()} Benign, {(y == 1).sum()} Attack)",
         "Models trained on 2017 only, applied unchanged. Target: Binary (Benign=0, Attack=1).", ""]
for name in models:
    pred = np.concatenate(preds[name])
    lines += [f"===== {name} on 2018 =====",
              f"macro-F1: {f1_score(y, pred, average='macro'):.4f}", "",
              classification_report(y, pred, target_names=["Benign", "Attack"], digits=4),
              "Confusion matrix (rows = true, columns = predicted):",
              "              pred Benign  pred Attack"]
    cm = confusion_matrix(y, pred, labels=[0, 1])
    lines += [f"true Benign   {cm[0, 0]:>11}  {cm[0, 1]:>11}",
              f"true Attack   {cm[1, 0]:>11}  {cm[1, 1]:>11}", "",
              "Detection rate per original label (% predicted as Attack):"]
    res = pd.DataFrame({"Label": labels, "pred": pred})
    for label, grp in res.groupby("Label"):
        if label == "BENIGN":
            continue
        lines.append(f"  {label:<30} {100 * grp['pred'].mean():6.2f}%  (n={len(grp)})")
    fp = res.loc[res["Label"] == "BENIGN", "pred"].mean()
    lines += [f"  (BENIGN wrongly flagged as Attack: {100 * fp:.2f}%)", ""]

Path("results").mkdir(exist_ok=True)
Path("results/results_2018.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
