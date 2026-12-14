"""DIAGNOSIS ONLY: how do the features that the 2017 models rely on differ in 2018?

Nothing is trained, tuned or selected here. Models are loaded as saved. The output
explains the failure; it must NOT be used to pick features or settings (that would
be tuning on 2018).

For each feature and each comparison we report the % of 2018 flows whose value lies
outside the 1st-99th percentile range of the matching 2017 training flows
("how often does 2018 look unlike anything 2017 showed for this traffic type?").
Comparisons: Benign vs Benign, DoS Hulk vs DoS Hulk, and DoS Hulk that carries
data (bytes > 0 and backward packets > 0) vs all 2017 DoS Hulk.

No randomness, so no --seed. Usage: python src/diagnose_shift.py
"""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent
PROC = ROOT / "data" / "processed"

tr = pd.read_parquet(PROC / "train_2017.parquet")
features = [c for c in tr.columns if c not in ("Label", "Binary")]

# Only the labels we compare, read chunk by chunk (low memory).
parts = []
pf = pq.ParquetFile(PROC / "cleaned_2018.parquet")
for i in range(pf.num_row_groups):
    g = pf.read_row_group(i).to_pandas()
    parts.append(g[g["Label"].isin(["BENIGN", "DoS Hulk"])])
d18 = pd.concat(parts, ignore_index=True)
del parts

carries = ((d18["Total Length of Fwd Packets"] + d18["Total Length of Bwd Packets"]) > 0) & \
          (d18["Total Backward Packets"] > 0)

ref_b, ref_h = tr[tr.Label == "BENIGN"], tr[tr.Label == "DoS Hulk"]
sets = {
    "Benign": (ref_b, d18[d18.Label == "BENIGN"]),
    "Hulk (all)": (ref_h, d18[d18.Label == "DoS Hulk"]),
    "Hulk carrying data": (ref_h, d18[(d18.Label == "DoS Hulk") & carries]),
}

# Which features do the 2017 models use? (importance, each scaled to sum to 1, then averaged)
rf = joblib.load(ROOT / "models" / "RandomForest.joblib")
lgb = joblib.load(ROOT / "models" / "LightGBM.joblib")
imp = pd.Series(rf.feature_importances_, index=features)
imp = imp / imp.sum()
li = pd.Series(lgb.feature_importances_, index=features, dtype=float)
imp = ((imp + li / li.sum()) / 2).sort_values(ascending=False)

rows = []
for f in features:
    row = {"feature": f, "importance": imp[f]}
    for name, (ref, new) in sets.items():
        lo, hi = ref[f].quantile([0.01, 0.99])
        row[f"{name} outside%"] = 100 * ((new[f] < lo) | (new[f] > hi)).mean()
        row[f"{name} median 2017"] = ref[f].median()
        row[f"{name} median 2018"] = new[f].median()
    rows.append(row)
res = pd.DataFrame(rows).set_index("feature").loc[imp.index]

pd.set_option("display.width", 250, "display.max_columns", 30, "display.float_format", "{:.4g}".format)
lines = ["Feature shift diagnosis (analysis only, nothing trained or tuned).",
         f"2018 rows used: Benign {len(sets['Benign'][1])}, Hulk {len(sets['Hulk (all)'][1])}, "
         f"Hulk carrying data {len(sets['Hulk carrying data'][1])}", "",
         "Top 15 features by importance in the 2017 models (average of RF and LightGBM):",
         res.head(15)[["importance"] + [c for c in res.columns if "outside" in c]].to_string(), ""]
for name in sets:
    col = f"{name} outside%"
    lines.append(f"[{name}] features where over 50% of 2018 flows fall outside the 2017 1-99% range: "
                 f"{int((res[col] > 50).sum())} of {len(features)}")
lines += ["", "Medians (2017 vs 2018) for the top 15 features:",
          res.head(15)[[c for c in res.columns if "median" in c]].to_string()]
Path("results").mkdir(exist_ok=True)
Path("results/diagnose_shift.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
