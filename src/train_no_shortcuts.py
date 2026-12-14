"""Finding 3: retrain Random Forest and LightGBM WITHOUT 6 known shortcut features.

4 of the 6 features are named in published research (Engelen et al. 2021, "TCP appendices"):
Fwd Header Length, Total Fwd Packets, min_seg_size_forward, Init_Win_bytes_forward.
The other 2 (Init_Win_bytes_backward, Bwd Header Length) were added by the user as backward
counterparts, by analogy. None of the choice comes from 2018 data. This is a one-shot experiment: do not change DROP after seeing
2018 results (that would be tuning on 2018).

Same split (train_2017 / test_2017, made with seed 42) and same model settings as src/train.py.
Test sets: 2017 test split, 2018 deduplicated, 2018 all flows (duplicates kept).
2018 is used for TESTING only; nothing is fitted or tuned on it.

Writes results/results_no_shortcuts.txt. The comparison chart is drawn by src/make_charts.py,
which reads the numbers from the results files.

Usage: python src/train_no_shortcuts.py --seed 42
"""
import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clean  # reuse its reading/renaming code for the raw 2018 file (importing runs nothing)

p = argparse.ArgumentParser()
p.add_argument("--seed", type=int, default=42)
args = p.parse_args()

ROOT = clean.ROOT
PROC, RES = ROOT / "data" / "processed", ROOT / "results"
(ROOT / "models").mkdir(exist_ok=True)

DROP = ["Init_Win_bytes_forward", "Init_Win_bytes_backward", "Fwd Header Length",
        "Bwd Header Length", "Total Fwd Packets", "min_seg_size_forward"]
train = pd.read_parquet(PROC / "train_2017.parquet")
test17 = pd.read_parquet(PROC / "test_2017.parquet")
all_feats = [c for c in train.columns if c not in ("Label", "Binary")]
assert all(d in all_feats for d in DROP), "a dropped feature name is missing"
FEATS = [c for c in all_feats if c not in DROP]
assert len(FEATS) == 70, len(FEATS)
to_int = {"Benign": 0, "Attack": 1}

# ---------------------------------------------------------------- train (same settings as train.py)
models = {
    "RandomForest": RandomForestClassifier(n_estimators=100, random_state=args.seed, n_jobs=-1),
    "LightGBM": LGBMClassifier(random_state=args.seed, verbose=-1),
}
for name, m in models.items():
    m.fit(train[FEATS], train["Binary"].map(to_int))
    joblib.dump(m, ROOT / "models" / f"{name}_no_shortcuts.joblib")
del train

SUB = 100_000


def predict_frame(g, parts):
    """Predict a dataframe (features + Label) in pieces; keep only Label + predictions."""
    for s in range(0, len(g), SUB):
        part = g.iloc[s:s + SUB]
        out = pd.DataFrame({"Label": part["Label"].to_numpy()})
        for name, m in models.items():
            out[name] = m.predict(part[FEATS])
        parts.append(out)


def from_parquet(path):
    parts = []
    pf = pq.ParquetFile(path)
    for i in range(pf.num_row_groups):
        g = pf.read_row_group(i).to_pandas()
        if len(g):
            predict_frame(g, parts)
    return pd.concat(parts, ignore_index=True)


def from_raw_2018_all_flows():
    """Raw 2018 CSV, same cleaning as clean.py but duplicates KEPT."""
    parts = []
    for f in clean.RAW_2018:
        for raw, numeric in clean.read_chunks(f, clean.CHUNK):
            chunk, _ = clean.prepare(raw, 2018, f)
            if not numeric:
                num = pd.DataFrame(index=chunk.index)
                for c in all_feats:
                    num[c] = pd.to_numeric(chunk[c], errors="coerce").astype(np.float32)
                num["Label"] = chunk["Label"]
                chunk = num
            chunk = chunk[all_feats + ["Label"]]
            chunk = chunk[np.isfinite(chunk[all_feats].to_numpy()).all(axis=1)]
            chunk = chunk.assign(Label=chunk["Label"].map(clean.LABELS_2018))
            predict_frame(chunk, parts)
            del chunk, raw
    return pd.concat(parts, ignore_index=True)


# 2017 test: predict directly
parts17 = []
predict_frame(test17, parts17)
sets = {
    "2017 test": pd.concat(parts17, ignore_index=True),
    "2018 deduplicated": from_parquet(PROC / "cleaned_2018.parquet"),
    "2018 all flows": from_raw_2018_all_flows(),
}

# ---------------------------------------------------------------- report
lines = [f"Retrained WITHOUT 6 shortcut features (70 features left). seed={args.seed}",
         f"Dropped: {', '.join(DROP)}",
         "Same train/test split and model settings as src/train.py. 2018 used for testing only.", ""]
new_f1 = {}
for title, df in sets.items():
    y = (df["Label"] != "BENIGN").astype(int).to_numpy()
    lines += [f"######## {title}: {len(df)} rows ({(y == 0).sum()} Benign, {(y == 1).sum()} Attack) ########", ""]
    for name in models:
        pred = df[name].to_numpy()
        new_f1[(title, name)] = f1_score(y, pred, average="macro", zero_division=0)
        lines += [f"===== {name} =====",
                  f"macro-F1: {new_f1[(title, name)]:.4f}", "",
                  classification_report(y, pred, target_names=["Benign", "Attack"], digits=4, zero_division=0),
                  "Confusion matrix (rows = true, columns = predicted):",
                  "              pred Benign  pred Attack"]
        cm = confusion_matrix(y, pred, labels=[0, 1])
        lines += [f"true Benign   {cm[0, 0]:>11}  {cm[0, 1]:>11}",
                  f"true Attack   {cm[1, 0]:>11}  {cm[1, 1]:>11}", "",
                  "Detection rate per original label (% predicted as Attack):"]
        for label, g in df.groupby("Label"):
            if label != "BENIGN":
                lines.append(f"  {label:<30} {100 * g[name].mean():6.2f}%  (n={len(g)})")
        lines += [f"  (BENIGN wrongly flagged as Attack: {100 * df.loc[df.Label == 'BENIGN', name].mean():.2f}%)", ""]
(RES / "results_no_shortcuts.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))


print("Saved results/results_no_shortcuts.txt. Run src/make_charts.py to draw the comparison chart.")
