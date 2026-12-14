"""Extra TEST-ONLY analyses with the saved 2017-trained models (nothing is fitted on 2018).

A. 2018 "all flows" (duplicates kept): same report as the main 2018 test.
B. Broken-flow check on three datasets (2018 deduplicated, 2018 all flows, 2017 test split):
   - "broken" flow = zero total bytes OR no backward packets (likely failed connection / fragment)
   - "carries data" flow = has bytes AND has backward packets
   Detection rate is reported separately for the two groups.

No randomness, so no --seed. Usage: python src/test_2018_extras.py
"""
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.metrics import classification_report, confusion_matrix, f1_score

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clean  # reuse its reading/renaming code (importing it runs nothing)

ROOT = clean.ROOT
PROC = ROOT / "data" / "processed"
FEATURES = [c for c in pq.read_schema(PROC / "train_2017.parquet").names
            if c not in ("Label", "Binary")]
assert FEATURES == clean.FEATURES
MODELS = {n: joblib.load(ROOT / "models" / f"{n}.joblib") for n in ("RandomForest", "LightGBM")}
SUB = 100_000  # predict this many rows at a time (low memory)


def score_frame(g, parts):
    """Predict one dataframe (features + Label) with both models, store small arrays."""
    for s in range(0, len(g), SUB):
        part = g.iloc[s:s + SUB]
        out = pd.DataFrame({"Label": part["Label"].to_numpy()})
        X = part[FEATURES]
        for name, m in MODELS.items():
            out[name] = m.predict(X)
        out["zero_bytes"] = ((part["Total Length of Fwd Packets"] + part["Total Length of Bwd Packets"]) == 0).to_numpy()
        out["no_bwd"] = (part["Total Backward Packets"] == 0).to_numpy()
        parts.append(out)


def from_parquet(path):
    parts = []
    pf = pq.ParquetFile(path)
    for i in range(pf.num_row_groups):
        g = pf.read_row_group(i).to_pandas()
        if len(g):
            score_frame(g, parts)
    return pd.concat(parts, ignore_index=True)


def from_raw_2018_all_flows():
    """Raw 2018 CSV -> same cleaning as clean.py (names, labels, drop non-finite) but KEEP duplicates."""
    parts = []
    for f in clean.RAW_2018:
        for raw, numeric in clean.read_chunks(f, clean.CHUNK):
            chunk, _ = clean.prepare(raw, 2018, f)
            if not numeric:
                num = pd.DataFrame(index=chunk.index)
                for c in FEATURES:
                    num[c] = pd.to_numeric(chunk[c], errors="coerce").astype(np.float32)
                num["Label"] = chunk["Label"]
                chunk = num
            chunk = chunk[FEATURES + ["Label"]]
            chunk = chunk[np.isfinite(chunk[FEATURES].to_numpy()).all(axis=1)]
            chunk = chunk.assign(Label=chunk["Label"].map(clean.LABELS_2018))
            score_frame(chunk, parts)
            del chunk, raw
    return pd.concat(parts, ignore_index=True)


def full_report(df, title, lines):
    y = (df["Label"] != "BENIGN").astype(int).to_numpy()
    lines += [f"######## {title}: {len(df)} rows ({(y == 0).sum()} Benign, {(y == 1).sum()} Attack) ########", ""]
    for name in MODELS:
        pred = df[name].to_numpy()
        lines += [f"===== {name} =====",
                  f"macro-F1: {f1_score(y, pred, average='macro', zero_division=0):.4f}", "",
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


def broken_report(df, title, lines):
    df = df.assign(broken=df["zero_bytes"] | df["no_bwd"])
    lines += [f"######## Broken-flow check: {title} ########",
              "broken = zero total bytes OR no backward packets; carries data = neither", ""]
    lines.append(f"{'Label':<28}{'rows':>9}{'zero bytes':>12}{'no bwd pkts':>13}{'broken':>10}{'broken %':>10}")
    for label, g in df.groupby("Label"):
        lines.append(f"{label:<28}{len(g):>9}{int(g.zero_bytes.sum()):>12}{int(g.no_bwd.sum()):>13}"
                     f"{int(g.broken.sum()):>10}{100 * g.broken.mean():>9.1f}%")
    lines.append("")
    for name in MODELS:
        lines.append(f"--- {name}: % predicted Attack ---")
        lines.append(f"{'Label':<28}{'broken (n)':>18}{'carries data (n)':>22}")
        for label, g in df.groupby("Label"):
            b, d = g[g.broken], g[~g.broken]
            fmt = lambda x: f"{100 * x[name].mean():6.2f}% ({len(x)})" if len(x) else "      n/a (0)"
            tag = label + (" [false alarm]" if label == "BENIGN" else "")
            lines.append(f"{tag:<28}{fmt(b):>18}{fmt(d):>22}")
        # attack flows that carry data, all attack types together
        att = df[(df.Label != "BENIGN") & (~df.broken)]
        if len(att):
            lines.append(f"{'ALL ATTACKS carrying data':<28}{'':>18}{100 * att[name].mean():>14.2f}% ({len(att)})")
        lines.append("")


lines = ["Extra test-only analyses. Models trained on 2017 only, applied unchanged.", ""]

dedup18 = from_parquet(PROC / "cleaned_2018.parquet")
all18 = from_raw_2018_all_flows()
test17 = from_parquet(PROC / "test_2017.parquet")

# A. 2018 all flows (duplicates kept)
full_report(all18, "2018 ALL FLOWS (duplicates kept)", lines)
# B. broken-flow check
broken_report(dedup18, "2018 deduplicated (main test set)", lines)
broken_report(all18, "2018 all flows", lines)
broken_report(test17, "2017 held-out test split (for comparison)", lines)

Path("results").mkdir(exist_ok=True)
Path("results/results_2018_extras.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
