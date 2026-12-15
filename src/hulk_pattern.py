"""Diagnosis only: does the "2018 Hulk pattern" look Benign to the 2017 models?

Pattern (fixed before running, taken from the typical 2018 Hulk flow; see DECISIONS.md):
    Total Backward Packets == 0  AND  Total Fwd Packets <= 3  AND  Flow Duration < 100,000 microseconds (0.1 s)

Reports:
  1. 2017 training flows matching the pattern, by label (count and %)
  2. 2018 Hulk flows matching the pattern (count and %)  [deduplicated 2018 = main test set]
  3. Both saved seed-42 models: % predicted Benign for matching 2017 flows (by label) and matching 2018 Hulk flows
  4. Verdict against the criteria fixed before running

Nothing is trained, tuned or selected. 2018 is used for testing only. No randomness, so no --seed.
Usage: python src/hulk_pattern.py
"""
from pathlib import Path

import joblib
import pandas as pd
import pyarrow.parquet as pq

ROOT = Path(__file__).resolve().parent.parent
PROC = ROOT / "data" / "processed"
THRESH = 90.0  # percent, both criteria


def matches(df):
    return ((df["Total Backward Packets"] == 0) & (df["Total Fwd Packets"] <= 3)
            & (df["Flow Duration"] < 100_000)).to_numpy()


train17 = pd.read_parquet(PROC / "train_2017.parquet")
test17 = pd.read_parquet(PROC / "test_2017.parquet")
FEATURES = [c for c in train17.columns if c not in ("Label", "Binary")]
MODELS = {n: joblib.load(ROOT / "models" / f"{n}.joblib") for n in ("RandomForest", "LightGBM")}

# 2018 Hulk flows, read group by group to save memory
hulk_total, hulk_match = 0, []
pf = pq.ParquetFile(PROC / "cleaned_2018.parquet")
for i in range(pf.num_row_groups):
    g = pf.read_row_group(i).to_pandas()
    g = g[g["Label"] == "DoS Hulk"]
    hulk_total += len(g)
    if len(g):
        hulk_match.append(g[matches(g)])
hulk18 = pd.concat(hulk_match, ignore_index=True)

lines = ["Hulk-pattern diagnosis (nothing trained or tuned). Saved seed-42 models, applied unchanged.",
         "Pattern: Total Backward Packets == 0 AND Total Fwd Packets <= 3 AND Flow Duration < 100,000 us (0.1 s).", ""]


def label_table(df, title):
    m = df[matches(df)]
    out = [title, f"{'Label':<30}{'matching':>10}{'% of matching':>15}{'label total':>13}{'% of label':>12}"]
    tot = df["Label"].value_counts()
    for label, n in m["Label"].value_counts().items():
        out.append(f"{label:<30}{n:>10}{100 * n / len(m):>14.1f}%{tot[label]:>13}{100 * n / tot[label]:>11.1f}%")
    out.append(f"{'ALL':<30}{len(m):>10}{'100.0%':>15}{len(df):>13}{100 * len(m) / len(df):>11.1f}%")
    return m, out


# 1. 2017 training flows
m17, tab = label_table(train17, "1. 2017 TRAINING flows matching the pattern")
benign_share = 100 * (m17["Label"] == "BENIGN").mean()
lines += tab + [f"  -> {benign_share:.1f}% of matching 2017 training flows are Benign.", ""]

# 2. 2018 Hulk
lines += ["2. 2018 DoS Hulk flows (deduplicated, main test set) matching the pattern",
          f"  {len(hulk18)} of {hulk_total} ({100 * len(hulk18) / hulk_total:.1f}%)", ""]

# 3. predictions
lines.append("3. % predicted BENIGN by the saved models")
pb = {}
for name, m in MODELS.items():
    lines.append(f"--- {name} ---")
    pred = m.predict(m17[FEATURES])
    r = pd.DataFrame({"Label": m17["Label"].to_numpy(), "benign": pred == 0})
    lines.append("  matching 2017 training flows (in-sample: the model was trained on these):")
    for label, g in r.groupby("Label"):
        lines.append(f"    {label:<28}{100 * g.benign.mean():6.2f}% predicted Benign (n={len(g)})")
    lines.append(f"    {'ALL':<28}{100 * r.benign.mean():6.2f}% predicted Benign (n={len(r)})")
    t17m = test17[matches(test17)]
    pt = pd.Series(m.predict(t17m[FEATURES]) == 0, index=t17m.index)
    lines.append("  matching 2017 TEST split flows (not seen in training):")
    for label, g in pt.groupby(t17m["Label"]):
        lines.append(f"    {label:<28}{100 * g.mean():6.2f}% predicted Benign (n={len(g)})")
    pb[name] = 100 * (m.predict(hulk18[FEATURES]) == 0).mean()
    lines += [f"  matching 2018 Hulk flows: {pb[name]:.2f}% predicted Benign (n={len(hulk18)})", ""]

# 4. verdict
a = benign_share >= THRESH
b = all(v >= THRESH for v in pb.values())
lines += ["4. Verdict against the criteria fixed before running",
          f"(a) at least {THRESH:.0f}% of matching 2017 training flows are Benign: {benign_share:.1f}%  -> {'MET' if a else 'NOT MET'}",
          f"(b) both models predict Benign for at least {THRESH:.0f}% of matching 2018 Hulk flows: "
          + ", ".join(f"{n} {v:.2f}%" for n, v in pb.items()) + f"  -> {'MET' if b else 'NOT MET'}",
          f"VERDICT: {'SUPPORTED' if a and b else ('PARTLY SUPPORTED' if a or b else 'NOT SUPPORTED')}", "",
          "Caveats: the pattern was read off the 2018 Hulk medians, so this diagnoses the failure and is not a fair "
          "generalisation test. Matching 2018 Hulk flows are only a subset of all 2018 Hulk; the rest is not covered. "
          "A model predicting Benign for these flows shows what it does, not why."]
(ROOT / "results").mkdir(exist_ok=True)
(ROOT / "results" / "hulk_pattern.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
