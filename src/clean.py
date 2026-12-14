"""Clean and align CIC-IDS2017 and CSE-CIC-IDS2018.

For each dataset separately (nothing is shared between them):
  1. read the CSV files (only as text first, then convert numbers to float32)
  2. strip spaces from column names
  3. (2018 only) rename columns to the 2017 names
  4. drop duplicate / 2018-only / port columns
  5. fix label spelling, add a Binary column (Benign / Attack)
  6. remove rows with missing or infinite values
  7. remove exact duplicate rows
  8. save to data/processed/*.parquet and write results/cleaning_report.txt

No randomness is used here, so there is no --seed argument.
"""
import glob
import re
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
RAW_2017 = sorted(glob.glob(str(ROOT / "data" / "raw" / "2017" / "*.csv")))
RAW_2018 = sorted(glob.glob(str(ROOT / "data" / "raw" / "2018" / "*.csv")))
OUT_DIR = ROOT / "data" / "processed"
REPORT = ROOT / "results" / "cleaning_report.txt"
CHUNK = 500_000

# 2018 name -> 2017 name (both with spaces stripped). 76 features.
MAP_2018_TO_2017 = {
    "Flow Duration": "Flow Duration",
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "Flow IAT Mean": "Flow IAT Mean",
    "Flow IAT Std": "Flow IAT Std",
    "Flow IAT Max": "Flow IAT Max",
    "Flow IAT Min": "Flow IAT Min",
    "Fwd IAT Tot": "Fwd IAT Total",
    "Fwd IAT Mean": "Fwd IAT Mean",
    "Fwd IAT Std": "Fwd IAT Std",
    "Fwd IAT Max": "Fwd IAT Max",
    "Fwd IAT Min": "Fwd IAT Min",
    "Bwd IAT Tot": "Bwd IAT Total",
    "Bwd IAT Mean": "Bwd IAT Mean",
    "Bwd IAT Std": "Bwd IAT Std",
    "Bwd IAT Max": "Bwd IAT Max",
    "Bwd IAT Min": "Bwd IAT Min",
    "Fwd PSH Flags": "Fwd PSH Flags",
    "Bwd PSH Flags": "Bwd PSH Flags",
    "Fwd URG Flags": "Fwd URG Flags",
    "Bwd URG Flags": "Bwd URG Flags",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s",
    "Bwd Pkts/s": "Bwd Packets/s",
    "Pkt Len Min": "Min Packet Length",
    "Pkt Len Max": "Max Packet Length",
    "Pkt Len Mean": "Packet Length Mean",
    "Pkt Len Std": "Packet Length Std",
    "Pkt Len Var": "Packet Length Variance",
    "FIN Flag Cnt": "FIN Flag Count",
    "SYN Flag Cnt": "SYN Flag Count",
    "RST Flag Cnt": "RST Flag Count",
    "PSH Flag Cnt": "PSH Flag Count",
    "ACK Flag Cnt": "ACK Flag Count",
    "URG Flag Cnt": "URG Flag Count",
    "CWE Flag Count": "CWE Flag Count",
    "ECE Flag Cnt": "ECE Flag Count",
    "Down/Up Ratio": "Down/Up Ratio",
    "Pkt Size Avg": "Average Packet Size",
    "Fwd Seg Size Avg": "Avg Fwd Segment Size",
    "Bwd Seg Size Avg": "Avg Bwd Segment Size",
    "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk",
    "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk",
    "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
    "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk",
    "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk",
    "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
    "Subflow Fwd Pkts": "Subflow Fwd Packets",
    "Subflow Fwd Byts": "Subflow Fwd Bytes",
    "Subflow Bwd Pkts": "Subflow Bwd Packets",
    "Subflow Bwd Byts": "Subflow Bwd Bytes",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
    "Active Mean": "Active Mean",
    "Active Std": "Active Std",
    "Active Max": "Active Max",
    "Active Min": "Active Min",
    "Idle Mean": "Idle Mean",
    "Idle Std": "Idle Std",
    "Idle Max": "Idle Max",
    "Idle Min": "Idle Min",
}
FEATURES = list(MAP_2018_TO_2017.values())  # 76 names, in 2017 order

DROP_2018_ONLY = ["Protocol", "Timestamp"]
PORT_COLS = ["Destination Port", "Dst Port"]

# 2018 label spelling -> 2017 label spelling
LABELS_2018 = {
    "Benign": "BENIGN",
    "DoS attacks-Hulk": "DoS Hulk",
    "DoS attacks-SlowHTTPTest": "DoS Slowhttptest",
}
LABELS_2017 = {
    "BENIGN", "Bot", "DDoS", "DoS GoldenEye", "DoS Hulk", "DoS Slowhttptest",
    "DoS slowloris", "FTP-Patator", "Heartbleed", "Infiltration", "PortScan",
    "SSH-Patator", "Web Attack - Brute Force", "Web Attack - Sql Injection",
    "Web Attack - XSS",
}


def fix_label_2017(label: str) -> str:
    """'Web Attack <broken char> Brute Force' -> 'Web Attack - Brute Force'."""
    label = label.strip()
    return re.sub(r"^(Web Attack)\s+\S+\s+", r"\1 - ", label)


def read_chunks(f, chunksize):
    """Yield chunks of one CSV. First try reading numbers straight into float32
    (small in memory). If the file has text where numbers should be, re-read it
    as text and convert with errors -> NaN (those rows are removed later)."""
    header = pd.read_csv(f, nrows=0, encoding="latin-1")
    dtypes = {c: (str if c.strip() == "Label" else np.float32) for c in header.columns}
    try:
        chunks = list(pd.read_csv(f, dtype=dtypes, encoding="latin-1", chunksize=chunksize))
        for c in chunks:
            yield c, True
    except (ValueError, TypeError):
        for c in pd.read_csv(f, dtype=str, encoding="latin-1", chunksize=100_000):
            yield c, False


def prepare(chunk, year, f):
    """Strip names, rename, drop columns, fix labels for one chunk."""
    chunk.columns = [c.strip() for c in chunk.columns]
    hdr = None
    if year == 2017:
        # pandas names the second 'Fwd Header Length' as '.1'
        a = pd.to_numeric(chunk["Fwd Header Length"], errors="coerce")
        b = pd.to_numeric(chunk["Fwd Header Length.1"], errors="coerce")
        hdr = (len(chunk), int((~((a == b) | (a.isna() & b.isna()))).sum()))
        chunk = chunk.drop(columns=["Fwd Header Length.1"])
        chunk["Label"] = chunk["Label"].map(fix_label_2017)
    else:
        chunk = chunk.rename(columns=MAP_2018_TO_2017)
        chunk["Label"] = chunk["Label"].str.strip()
    chunk = chunk.drop(columns=[c for c in DROP_2018_ONLY + PORT_COLS if c in chunk.columns])
    missing = [c for c in FEATURES if c not in chunk.columns]
    extra = [c for c in chunk.columns if c not in FEATURES + ["Label"]]
    if missing or extra:
        raise SystemExit(f"Column mismatch in {f}: missing={missing} extra={extra}")
    return chunk, hdr


def clean(year, files, log):
    """Stream through the files chunk by chunk (low memory), writing Parquet as we go."""
    import pyarrow as pa
    import pyarrow.parquet as pq

    log(f"=== {year} ===")
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    out = OUT_DIR / f"cleaned_{year}.parquet"
    writer = None
    rep = {"year": year, "files": len(files), "rows_read": 0, "text_cells": 0,
           "hdr_dup_checked": 0, "hdr_dup_differs": 0, "removed_nonfinite": 0,
           "removed_duplicates": 0, "rows_final": 0}
    seen = np.empty(0, dtype=np.uint64)       # hashes of rows already kept
    feat_hashes, row_hashes = [], []          # for the "same features, different label" count
    label_counts = pd.Series(dtype="int64")
    neg = pd.Series(0, index=FEATURES, dtype="int64")

    for f in files:
        for raw, numeric in read_chunks(f, CHUNK):
            chunk, hdr = prepare(raw, year, f)
            rep["rows_read"] += len(chunk)
            if hdr:
                rep["hdr_dup_checked"] += hdr[0]
                rep["hdr_dup_differs"] += hdr[1]
            if not numeric:
                num = pd.DataFrame(index=chunk.index)
                for c in FEATURES:
                    conv = pd.to_numeric(chunk[c], errors="coerce")
                    rep["text_cells"] += int((conv.isna() & chunk[c].notna()).sum())
                    num[c] = conv.astype(np.float32)
                num["Label"] = chunk["Label"]
                chunk = num
            chunk = chunk[FEATURES + ["Label"]]

            # step: remove missing / infinite
            ok = np.isfinite(chunk[FEATURES].to_numpy()).all(axis=1)
            rep["removed_nonfinite"] += int((~ok).sum())
            chunk = chunk[ok]

            # labels (checked only on rows that survived)
            if year == 2018:
                unknown = set(chunk["Label"]) - set(LABELS_2018)
                if unknown:
                    raise SystemExit(f"Unknown 2018 labels: {unknown}")
                chunk = chunk.assign(Label=chunk["Label"].map(LABELS_2018))
            else:
                unknown = set(chunk["Label"]) - LABELS_2017
                if unknown:
                    raise SystemExit(f"Unknown 2017 labels: {unknown}")

            # step: remove exact duplicates (row hash over all features + label)
            h = pd.util.hash_pandas_object(chunk, index=False).to_numpy()
            keep = ~pd.Series(h).duplicated().to_numpy() & ~np.isin(h, seen)
            rep["removed_duplicates"] += int((~keep).sum())
            chunk = chunk[keep]
            seen = np.concatenate([seen, h[keep]])
            row_hashes.append(h[keep])
            feat_hashes.append(pd.util.hash_pandas_object(chunk[FEATURES], index=False).to_numpy())

            chunk = chunk.assign(Binary=np.where(chunk["Label"] == "BENIGN", "Benign", "Attack"))
            rep["rows_final"] += len(chunk)
            label_counts = label_counts.add(chunk["Label"].value_counts(), fill_value=0)
            neg += (chunk[FEATURES] < 0).sum()

            table = pa.Table.from_pandas(chunk.reset_index(drop=True), preserve_index=False)
            if writer is None:
                writer = pq.ParquetWriter(out, table.schema)
            writer.write_table(table.cast(writer.schema))
            log(f"  {Path(f).name}: kept so far {rep['rows_final']:,}")
    writer.close()

    fh = pd.Series(np.concatenate(feat_hashes))
    rep["feature_dups_diff_label"] = int(fh.duplicated(keep=False).sum())
    label_counts = label_counts.astype("int64").sort_values(ascending=False)
    rep["label_counts"] = label_counts
    rep["binary_counts"] = pd.Series({
        "Benign": int(label_counts.get("BENIGN", 0)),
        "Attack": int(label_counts.sum() - label_counts.get("BENIGN", 0)),
    })
    rep["negative"] = neg[neg > 0].sort_values(ascending=False)
    log(f"  saved {out} ({rep['rows_final']:,} rows)")
    return rep


def write_report(reps):
    lines = ["Cleaning report (generated by src/clean.py)", ""]
    for r in reps:
        lines += [
            f"=== CIC-IDS{r['year']} ({r['files']} file(s)) ===",
            f"Rows read:                                {r['rows_read']:>12,}",
            f"Removed: missing/infinite/non-numeric:    {r['removed_nonfinite']:>12,}",
            f"Removed: exact duplicates:                {r['removed_duplicates']:>12,}",
            f"Final rows:                               {r['rows_final']:>12,}",
            f"(text cells that were not numbers:        {r['text_cells']:>12,})",
        ]
        if r["year"] == 2017:
            lines.append(
                f"(Fwd Header Length vs its duplicate: {r['hdr_dup_differs']:,} of "
                f"{r['hdr_dup_checked']:,} rows differ)"
            )
        lines += [
            f"(rows sharing identical features but with a different label, kept: "
            f"{r['feature_dups_diff_label']:,})",
            "",
            "Final label counts:",
        ]
        lines += [f"  {k:<30}{v:>12,}" for k, v in r["label_counts"].items()]
        lines += ["", "Final binary counts:"]
        lines += [f"  {k:<30}{v:>12,}" for k, v in r["binary_counts"].items()]
        lines += ["", "Features containing negative values (cells with value < 0), left unchanged:"]
        if len(r["negative"]) == 0:
            lines.append("  none")
        else:
            lines += [f"  {k:<30}{v:>12,}" for k, v in r["negative"].items()]
        lines.append("")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines), encoding="utf-8")


def main():
    if not RAW_2017 or not RAW_2018:
        raise SystemExit("Raw files not found in data/raw/2017 or data/raw/2018")
    log = lambda m: print(m, flush=True)
    reps = [clean(2017, RAW_2017, log), clean(2018, RAW_2018, log)]
    write_report(reps)
    print(f"Report written to {REPORT}")


if __name__ == "__main__":
    main()
