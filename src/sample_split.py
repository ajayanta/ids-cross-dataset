"""Take a stratified ~300,000-row sample of cleaned 2017 data, then split 70/30.

Stratified = sampling is done inside each Label, so each label keeps its share.
Labels with fewer than --rare-below rows are kept completely.
Only 2017 data is used here. 2018 is never touched.

Usage: python src/sample_split.py --seed 42
"""
import argparse
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq
from sklearn.model_selection import train_test_split

p = argparse.ArgumentParser()
p.add_argument("--seed", type=int, default=42)
p.add_argument("--n", type=int, default=300_000, help="target sample size")
p.add_argument("--rare-below", type=int, default=1000,
               help="labels with fewer rows than this are kept completely")
p.add_argument("--test-size", type=float, default=0.30)
args = p.parse_args()

proc = Path("data/processed")
src = proc / "cleaned_2017.parquet"
# The full file is too big for memory, so: (1) read only Label, (2) choose which
# row numbers to keep, (3) read the file in chunks and keep only those rows.
labels = pd.read_parquet(src, columns=["Label"])["Label"]
counts = labels.value_counts()

# Rare labels: keep every row. Other labels: share the remaining slots in proportion.
rare = counts[counts < args.rare_below].index
common = counts.index.difference(rare)
n_left = args.n - int(counts[rare].sum())
frac = n_left / counts[common].sum()

keep = []
for label, idx in labels.groupby(labels).groups.items():
    idx = pd.Series(idx)
    if label in rare:
        keep.append(idx)
    else:
        keep.append(idx.sample(n=round(len(idx) * frac), random_state=args.seed))
keep = set(pd.concat(keep).tolist())

chunks, offset = [], 0
pf = pq.ParquetFile(src)
for i in range(pf.num_row_groups):
    g = pf.read_row_group(i).to_pandas()
    mask = [(offset + j) in keep for j in range(len(g))]
    chunks.append(g[mask])
    offset += len(g)
sample = pd.concat(chunks, ignore_index=True)
del chunks, g  # free memory early (this machine has little spare)
total_rows = int(counts.sum())

# Stratified 70/30 split by Label.
# Split the row numbers only (cheap), then pick the rows once.
train_idx, test_idx = train_test_split(
    range(len(sample)), test_size=args.test_size, stratify=sample["Label"],
    random_state=args.seed,
)
train = sample.iloc[sorted(train_idx)].reset_index(drop=True)
test = sample.iloc[sorted(test_idx)].reset_index(drop=True)
train.to_parquet(proc / "train_2017.parquet", index=False)
test.to_parquet(proc / "test_2017.parquet", index=False)


def table(d):
    return d["Label"].value_counts().rename_axis("Label").to_frame("rows")


lines = [f"seed={args.seed}  sample target={args.n}  rare-below={args.rare_below}",
         f"cleaned 2017 rows: {total_rows}  sample rows: {len(train) + len(test)}",
         f"rare labels kept completely: {sorted(rare)}",
         f"sampling fraction for other labels: {frac:.4f}", ""]
for name, d in [("TRAIN", train), ("TEST", test)]:
    lines += [f"== {name}: {len(d)} rows ==", "By Label:", table(d).to_string(),
              "By Binary:", d["Binary"].value_counts().to_string(), ""]
Path("results").mkdir(exist_ok=True)
Path("results/split_report.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
