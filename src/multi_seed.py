"""Repeat the main experiment with several seeds (default 42 1 2 3 4).

For each seed:
  1. draw a new ~300,000-row stratified sample from cleaned 2017 and split it 70/30
     (same method as sample_split.py; done in memory, no seed-42 files are overwritten)
  2. train Random Forest (100 trees) and LightGBM (defaults) on all 76 features
     (nothing is saved to models/)
  3. test on: 2017 test split, 2018 deduplicated, 2018 all flows (duplicates kept)
  4. record macro-F1 and per-class precision / recall / F1 (Attack recall = detection rate)
Then print mean +/- standard deviation over the seeds.

2018 is used for TESTING only. Nothing is fitted or tuned on it.
Memory: data is read in chunks. The "all flows" 2018 data is cleaned once and cached as a
parquet file in the cache folder (not in the project), then streamed for every seed.

Usage: python src/multi_seed.py --seeds 42 1 2 3 4 --cache <folder for the temp cache>
"""
import argparse
import sys
import time
from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq
from lightgbm import LGBMClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

sys.path.insert(0, str(Path(__file__).resolve().parent))
import clean  # reuse its reading/renaming code (importing it runs nothing)

p = argparse.ArgumentParser()
p.add_argument("--seeds", type=int, nargs="+", default=[42, 1, 2, 3, 4])
p.add_argument("--n", type=int, default=300_000, help="target sample size")
p.add_argument("--rare-below", type=int, default=1000)
p.add_argument("--test-size", type=float, default=0.30)
p.add_argument("--cache", default=None, help="folder for the temporary all-flows 2018 cache")
args = p.parse_args()

ROOT = clean.ROOT
PROC = ROOT / "data" / "processed"
FEATURES = clean.FEATURES
assert len(FEATURES) == 76
SUB = 100_000  # predict this many rows at a time
MODEL_NAMES = ["RandomForest", "LightGBM"]
SETS = ["2017 test", "2018 dedup", "2018 all flows"]
cache_dir = Path(args.cache) if args.cache else ROOT / "data" / "processed" / "_cache"
cache_dir.mkdir(parents=True, exist_ok=True)
ALL18 = cache_dir / "all_flows_2018.parquet"


def build_all_flows_cache():
    """Raw 2018 CSV -> same cleaning as test_2018_extras.py (duplicates kept) -> parquet."""
    if ALL18.exists():
        return
    writer = None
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
            tbl = pa.Table.from_pandas(chunk.reset_index(drop=True), preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(ALL18, tbl.schema)
            writer.write_table(tbl)
            del chunk, raw, tbl
    writer.close()


def draw_sample(seed, labels, counts, pf):
    """Same method as sample_split.py: stratified sample by Label, rare labels kept whole."""
    rare = counts[counts < args.rare_below].index
    common = counts.index.difference(rare)
    frac = (args.n - int(counts[rare].sum())) / counts[common].sum()
    keep = []
    for label, idx in labels.groupby(labels).groups.items():
        idx = pd.Series(idx)
        keep.append(idx if label in rare else idx.sample(n=round(len(idx) * frac), random_state=seed))
    keep = np.sort(pd.concat(keep).to_numpy())
    chunks, offset = [], 0
    for i in range(pf.num_row_groups):
        g = pf.read_row_group(i).to_pandas()
        lo, hi = np.searchsorted(keep, [offset, offset + len(g)])
        chunks.append(g.iloc[keep[lo:hi] - offset])
        offset += len(g)
        del g
    sample = pd.concat(chunks, ignore_index=True)
    train_idx, test_idx = train_test_split(range(len(sample)), test_size=args.test_size,
                                           stratify=sample["Label"], random_state=seed)
    return (sample.iloc[sorted(train_idx)].reset_index(drop=True),
            sample.iloc[sorted(test_idx)].reset_index(drop=True))


def stream(path):
    """Yield (features, is_attack array) pieces of at most SUB rows from a parquet file."""
    pf = pq.ParquetFile(path)
    for i in range(pf.num_row_groups):
        g = pf.read_row_group(i).to_pandas()
        for s in range(0, len(g), SUB):
            part = g.iloc[s:s + SUB]
            yield part[FEATURES], (part["Label"] != "BENIGN").to_numpy().astype(int)


def evaluate(models, path):
    """Return {model: 2x2 confusion matrix (rows = true, cols = predicted)}, 0 = Benign, 1 = Attack."""
    cms = {n: np.zeros((2, 2), dtype=np.int64) for n in models}
    for X, y in stream(path):
        for n, m in models.items():
            pred = m.predict(X)
            for t in (0, 1):
                for q in (0, 1):
                    cms[n][t, q] += int(((y == t) & (pred == q)).sum())
    return cms


def metrics(cm):
    out = {}
    f1s = []
    for c, name in ((0, "Benign"), (1, "Attack")):
        tp, fp, fn = cm[c, c], cm[1 - c, c], cm[c, 1 - c]
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0.0
        out[name] = (prec, rec, f1)
        f1s.append(f1)
    out["macro_f1"] = float(np.mean(f1s))
    out["attack_recall"] = out["Attack"][1]
    out["n_benign"], out["n_attack"] = int(cm[0].sum()), int(cm[1].sum())
    out["caught"] = int(cm[1, 1])
    return out


# ---------------------------------------------------------------- run
t0 = time.time()
print("Preparing 2018 all-flows cache (once) ...", flush=True)
build_all_flows_cache()
src = PROC / "cleaned_2017.parquet"
labels = pd.read_parquet(src, columns=["Label"])["Label"]
counts = labels.value_counts()
pf17 = pq.ParquetFile(src)

# 2017 test split is written to a temp file so it can be streamed like the 2018 sets
results = {}  # (seed, model, set) -> metrics dict
for seed in args.seeds:
    print(f"\n=== seed {seed} (elapsed {time.time() - t0:.0f}s) ===", flush=True)
    train, test = draw_sample(seed, labels, counts, pf17)
    test_path = cache_dir / f"test_2017_seed{seed}.parquet"
    test.to_parquet(test_path, index=False)
    X_train, y_train = train[FEATURES], (train["Binary"] == "Attack").astype(int)
    print(f"train {len(train)} rows ({int(y_train.sum())} Attack), test {len(test)} rows", flush=True)
    models = {
        "RandomForest": RandomForestClassifier(n_estimators=100, random_state=seed, n_jobs=-1),
        "LightGBM": LGBMClassifier(random_state=seed, verbose=-1),
    }
    for n, m in models.items():
        m.fit(X_train, y_train)
    del train, X_train, test
    paths = {"2017 test": test_path, "2018 dedup": PROC / "cleaned_2018.parquet", "2018 all flows": ALL18}
    for s, path in paths.items():
        for n, cm in evaluate(models, path).items():
            results[(seed, n, s)] = metrics(cm)
            r = results[(seed, n, s)]
            print(f"  {n:<12} {s:<15} macro-F1 {r['macro_f1']:.4f}  attack recall {r['attack_recall']:.4f}", flush=True)
    test_path.unlink()
    del models

# ---------------------------------------------------------------- report
sd = lambda v: float(np.std(v, ddof=1)) if len(v) > 1 else float("nan")
lines = [f"Multi-seed repeat of the main experiment. seeds={args.seeds}  sample target={args.n}  "
         f"rare-below={args.rare_below}  test-size={args.test_size}",
         "Each seed: new stratified sample + new 70/30 split of cleaned 2017, new models (all 76 features).",
         "Models are trained on 2017 only and applied unchanged to the 2018 sets. Std = sample std (ddof=1).",
         "Attack recall = share of true Attack flows predicted Attack.", ""]

lines += ["################ SUMMARY: mean +/- std over seeds ################", "",
          f"{'Model':<14}{'Test set':<17}{'macro-F1':>20}{'Attack recall':>22}"]
for n in MODEL_NAMES:
    for s in SETS:
        f1 = [results[(sd_, n, s)]["macro_f1"] for sd_ in args.seeds]
        rc = [results[(sd_, n, s)]["attack_recall"] for sd_ in args.seeds]
        lines.append(f"{n:<14}{s:<17}{np.mean(f1):>12.4f} +/- {sd(f1):.4f}{np.mean(rc):>14.4f} +/- {sd(rc):.4f}")
    lines.append("")

lines += ["################ PER SEED ################", ""]
for seed in args.seeds:
    lines.append(f"---- seed {seed} ----")
    lines.append(f"{'Model':<14}{'Test set':<17}{'macro-F1':>9}  {'Benign P/R/F1':<24}{'Attack P/R/F1':<24}{'caught/attacks':>20}")
    for n in MODEL_NAMES:
        for s in SETS:
            r = results[(seed, n, s)]
            b, a = r["Benign"], r["Attack"]
            lines.append(f"{n:<14}{s:<17}{r['macro_f1']:>9.4f}  "
                         f"{b[0]:.4f}/{b[1]:.4f}/{b[2]:.4f}   {a[0]:.4f}/{a[1]:.4f}/{a[2]:.4f}"
                         f"{r['caught']:>12}/{r['n_attack']}")
    lines.append("")
lines.append(f"Total run time: {time.time() - t0:.0f} s")

Path("results").mkdir(exist_ok=True)
Path("results/multi_seed.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n" + "\n".join(lines))
