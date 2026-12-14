# Progress

## Step 1: first look at the data (src/explore.py)
- Done: wrote and ran src/explore.py. Output saved to results/explore_summary.txt.
- Results: 2017 has 2,830,743 rows, 79 columns, 15 labels, 80.3% BENIGN. 2018 file has 1,048,574 rows, 80 columns, 3 labels (Benign, DoS Hulk, DoS SlowHTTPTest).
- Columns: 28 names identical; 51 only in 2017; 52 only in 2018. Most are renames of the same measurement. Truly new in 2018: Protocol, Timestamp.
- Notes: label names differ in spelling between years; 2018 row count is almost exactly Excel's limit (possible truncation); 2017 has duplicate column "Fwd Header Length.1".
- Prediction check: 80% benign was right; "about 30 different columns" was too low (about 51-52, mostly renames).
- Decision: main experiment is binary (Benign vs Attack), because 2018 has only 2 attack types. We will also report per-attack-type detection rates for 2018. Multi-class can be added later (see DECISIONS.md).
- Next step: decide how to rename columns and map labels to Benign/Attack, then build the 2017 training sample.

## Step 2: clean and align both datasets (src/clean.py)
- Done: wrote and ran src/clean.py (no --seed, no randomness). Outputs: data/processed/cleaned_2017.parquet, data/processed/cleaned_2018.parquet, results/cleaning_report.txt.
- Decision: Destination Port / Dst Port dropped from both datasets (see DECISIONS.md). 76 features per dataset, matched by name mapping; none unmatched.
- 2017: 2,830,743 rows read -> 2,867 removed (missing/inf) -> 628,872 exact duplicates removed -> 2,199,004 final (1,862,527 Benign, 336,477 Attack).
- 2018: 1,048,575 rows read (one is a repeated header row) -> 1 removed -> 456,701 duplicates removed -> 591,873 final (446,619 Benign, 145,254 Attack).
- Surprise: after removing duplicates, 2018 DoS Slowhttptest dropped from 139,890 rows to only 55. DoS Hulk dropped from 461,912 to 145,199.
- Left unchanged: negative values (mostly Init_Win_bytes = -1, which is a "no value" marker).
- Pending decision: report 2018 results on both deduplicated data (main) and all flows (extra); logged as pending in DECISIONS.md.
- Next steps: (1) inspect the 2018 Slowhttptest duplicates, (2) finalise the 2018 test-set decision, (3) sample ~300,000 rows from 2017 (with --seed) and train baseline models. Ask for your prediction before running them.

## Step 3: sample and split 2017 (src/sample_split.py)
- Done: wrote and ran `python src/sample_split.py --seed 42`. Outputs: data/processed/train_2017.parquet (210,000 rows), data/processed/test_2017.parquet (90,000 rows), results/split_report.txt.
- Method: stratified 300,000-row sample by Label; labels under 1,000 rows kept completely (Heartbleed, Infiltration, SQL Injection, Web Attack XSS); other labels sampled at 13.61%. Then a stratified 70/30 split.
- Result: train is 177,498 Benign / 32,502 Attack; test is 76,071 Benign / 13,929 Attack. Heartbleed has only 8 train / 3 test rows, SQL Injection 15 / 6, Infiltration 25 / 11.
- Technical note: the script reads the parquet in chunks because the full file does not fit in memory on this machine.
- Next step: train baseline models (Random Forest, LightGBM) on train_2017, check on test_2017, then test on 2018. Ask for your prediction before running.
