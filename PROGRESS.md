# Progress

## Step 1: first look at the data (src/explore.py)
- Done: wrote and ran src/explore.py. Output saved to results/explore_summary.txt.
- Results: 2017 has 2,830,743 rows, 79 columns, 15 labels, 80.3% BENIGN. 2018 file has 1,048,574 rows, 80 columns, 3 labels (Benign, DoS Hulk, DoS SlowHTTPTest).
- Columns: 28 names identical; 51 only in 2017; 52 only in 2018. Most are renames of the same measurement. Truly new in 2018: Protocol, Timestamp.
- Notes: label names differ in spelling between years; 2018 row count is almost exactly Excel's limit (possible truncation); 2017 has duplicate column "Fwd Header Length.1".
- Prediction check: 80% benign was right; "about 30 different columns" was too low (about 51-52, mostly renames).
- Decision: main experiment is binary (Benign vs Attack), because 2018 has only 2 attack types. We will also report per-attack-type detection rates for 2018. Multi-class can be added later (see DECISIONS.md).
- Next step: decide how to rename columns and map labels to Benign/Attack, then build the 2017 training sample.
