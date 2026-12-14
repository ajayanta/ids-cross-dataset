"""First look at CIC-IDS2017 and CSE-CIC-IDS2018.

For each dataset: per-file row counts, per-file label counts, total label
counts, and number of columns. Then compare column names between the two.

Only the Label column is read when counting (files are large).
No randomness here, so no --seed argument is needed.
"""
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
DATASETS = {"2017": ROOT / "data" / "raw" / "2017",
            "2018": ROOT / "data" / "raw" / "2018"}
OUT_FILE = ROOT / "results" / "explore_summary.txt"
CHUNK = 500_000
ENC = "latin-1"  # some 2017 labels contain odd characters that break utf-8

lines = []


def say(text=""):
    """Print a line and remember it so we can save it to a file."""
    print(text)
    lines.append(text)


def read_columns(path):
    """Column names from the header only, with spaces stripped."""
    header = pd.read_csv(path, nrows=0, encoding=ENC)
    return [c.strip() for c in header.columns]


def count_labels(path):
    """Count rows per label, reading only the Label column.

    Returns (label_counts, rows, repeated_header_rows).
    """
    counts = pd.Series(dtype="int64")
    repeated = 0
    for chunk in pd.read_csv(path, usecols=lambda c: c.strip() == "Label",
                             chunksize=CHUNK, encoding=ENC, dtype=str):
        labels = chunk.iloc[:, 0].str.strip()
        is_header = labels == "Label"  # header row repeated inside the data
        repeated += int(is_header.sum())
        counts = counts.add(labels[~is_header].value_counts(), fill_value=0)
    counts = counts.astype("int64")
    return counts, int(counts.sum()), repeated


def explore(name, folder):
    say("=" * 70)
    say(f"DATASET {name}   ({folder})")
    say("=" * 70)
    files = sorted(folder.glob("*.csv"))
    if not files:
        say("  No CSV files found.")
        return set()

    total = pd.Series(dtype="int64")
    columns_per_file = {}
    for f in files:
        counts, rows, repeated = count_labels(f)
        columns_per_file[f.name] = read_columns(f)
        total = total.add(counts, fill_value=0).astype("int64")
        say(f"\nFile: {f.name}")
        say(f"  Rows: {rows:,}   Columns: {len(columns_per_file[f.name])}")
        if repeated:
            say(f"  (ignored {repeated:,} repeated header rows)")
        for label, n in counts.sort_values(ascending=False).items():
            say(f"    {label:<35} {n:>12,}")

    say(f"\nTOTAL label counts for dataset {name} ({int(total.sum()):,} rows)")
    for label, n in total.sort_values(ascending=False).items():
        say(f"    {label:<35} {n:>12,}")

    col_sets = [set(c) for c in columns_per_file.values()]
    all_cols = set.union(*col_sets)
    say(f"\nColumns in dataset {name}: {len(all_cols)} distinct "
        f"(per file: {sorted({len(c) for c in columns_per_file.values()})})")
    if len({frozenset(s) for s in col_sets}) > 1:
        say("  Note: the files do not all have the same columns.")
    say()
    return all_cols


def main():
    cols = {name: explore(name, folder) for name, folder in DATASETS.items()}
    c17, c18 = cols["2017"], cols["2018"]

    say("=" * 70)
    say("COLUMN COMPARISON (names stripped of spaces)")
    say("=" * 70)
    for title, group in [("In BOTH 2017 and 2018", c17 & c18),
                         ("ONLY in 2017", c17 - c18),
                         ("ONLY in 2018", c18 - c17)]:
        say(f"\n{title}: {len(group)}")
        for c in sorted(group):
            say(f"    {c}")

    OUT_FILE.parent.mkdir(exist_ok=True)
    OUT_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\nSaved to {OUT_FILE}")


if __name__ == "__main__":
    main()
