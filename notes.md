# Notes

## Prediction before running src/explore.py
- About 80% of 2017 rows are BENIGN.
- About 30 column names differ between 2017 and 2018.

## Day 1 – Exploration findings

1. 2017 is about 80% benign; 2018 Friday-16-02 is only about 43% benign.

   My comments:

2. Very rare classes in 2017: Heartbleed (11), SQL Injection (21), Infiltration (36).

   My comments:

3. DoS Hulk and DoS Slowhttptest exist in both years, so the cross-network test is fair.

   My comments:

4. The 2018 file has 1,048,574 rows, which is suspiciously close to Excel's row limit; the file may be truncated. Note as a limitation.

   My comments:

5. 2017 web attack labels have a broken character that needs fixing.

   My comments:

6. Most column names differ only by abbreviation; Fwd Header Length.1 is a duplicate column in 2017; Protocol and Timestamp exist only in 2018.

   My comments:

## Day 1 – Cleaning findings

1. 2017: about 22% of rows were duplicates and were removed. 2018: about 44%.

   My comments:

2. DoS Slowhttptest in 2018 went from 139,890 rows to 55 unique rows. Likely reason: slow HTTP attacks create many identical-looking flows (same small packets and timing).

   My comments:

3. Negative values (-1) in the Init_Win_bytes columns look like a "no value" marker; decide later.

   My comments:
