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

## Day 1 – 2018 file truncation check

The 2018 raw file most likely is cut short (not proven). Evidence:
1. It has exactly 1,048,576 lines (header + 1,048,575 data rows), which is Excel's row limit.
2. It is not in time order. The last row is at 10:36:33, but SlowHTTPTest flows run until 10:58:08 and Benign flows until 12:58:24, so more rows probably existed.
3. Time coverage is patchy: 908,339 rows in the 01:00 hour, none from 02:00 to 07:00, only 50 and 111 at 08:00 and 09:00, 139,984 at 10:00, a few dozen after that.
   My comment: unverified. The gaps may be caused by a 12-hour clock without AM/PM in the timestamps.
4. A repeated header line sits at data row 1,000,000, so the file may have been joined from pieces.

The file ends cleanly (full last row, newline at the end), so it is not cut mid-row.

Per-label time ranges (16 Feb 2018): Benign 01:00:32 to 12:58:24; DoS Hulk 01:45:27 to 01:48:44; DoS SlowHTTPTest 10:12:14 to 10:58:08.

Limitation to state in the report: the 2018 test set is probably a partial slice of that day. The 55 unique Slowhttptest flows may partly come from this. Inspect next session together with the Slowhttptest duplicates.

My comments:

## Prediction before running src/train.py (2017 test split)
1. Macro-F1: Random Forest about 0.97, LightGBM about 0.98 (same network, so easy).
2. Worst detected attacks: the rare ones (Heartbleed, SQL Injection, Infiltration), few training examples.
3. LightGBM wins slightly, both very close.

## Prediction before running the 2018 test
1. Macro-F1 will drop a lot, to about 0.6-0.7 (different network; same attacks may look different).
2. LightGBM still slightly better than Random Forest (it was better on 2017).
3. Slowhttptest detected worse than DoS Hulk (my reason: port 21 / looks like failed normal connections; note: SlowHTTPTest is an HTTP attack on port 80, and port is dropped anyway).

## Prediction before the broken-flow check
Many 2018 Hulk rows will have zero bytes. Detection will be somewhat better on attack flows that carry data, but still much lower than on 2017.

## Prediction before src/diagnose_shift.py
Most-relied-on features (packet size, packet counts, Init_Win_bytes) will be the ones that changed most for DoS Hulk, maybe over 50% of 2018 Hulk flows outside the 2017 range. Benign will change less, about 10-20%.

## Day 2 – Finding 2: diagnosis of why the detectors fail on 2018
1. The 2017 models rely mostly on packet-size features and Init_Win_bytes (Init_Win_bytes_forward 9.6%, Bwd Packet Length Std 7.2%, Init_Win_bytes_backward 6.9%).
2. 2017 DoS Hulk gets large server replies (median Bwd Packet Length Mean 1,932), while most 2018 DoS Hulk flows get none (median 0; 82% of deduplicated 2018 Hulk flows are broken). The 2018 Hulk flows that do carry data (median 234) are also not detected.
3. Benign traffic also shifts between the networks (e.g. median Packet Length Std 35 in 2017 vs 317 in 2018).
4. The range-based measure ("outside the 2017 1-99% range") was too weak, because 2017 values are very spread out and almost any 2018 value falls inside that wide range. The medians show the real change.

My comments:

## Day 2 – Hypothesis from the broken-flow chart
In 2017, 15.1% of Benign flows are broken vs 5.7% of Hulk; in 2018 it flips (1.0% Benign vs 82.4% Hulk). The 2017 model may have learned that broken-looking flows are normal, which could help explain why it calls 2018 Hulk Benign. This is a hypothesis, not proven.

My comments:

## Prediction before src/train_no_shortcuts.py (Finding 3)
1. 2017 test: macro-F1 barely changes (about 0.99), many other features still separate attacks.
2. 2018: improves only a little, to about 0.5 (both attacks and benign look different between networks, not just these features).
3. LightGBM copes slightly better, as before.

## Prediction before src/sanity_2018.py (train and test inside 2018)
1. Macro-F1 will be very high, above 0.98, because train and test come from the same network (like 2017 -> 2017). If so, the 2018 data is fine and the earlier failure is about the network difference.
(No prediction given for Slowhttptest or for RF vs LightGBM.)

## Prediction before src/multi_seed.py (5 seeds)
1. 2017 test macro-F1 stays around 0.996 with very little variation across seeds.
2. 2018 macro-F1 stays near 0.43 for every seed, because the failure is structural (the network difference), not by chance.
3. (Added by the user before results were seen, while the run was in progress.) Attack recall on 2018 will stay near 0% for every seed; on 2017 it will stay above 99%.
(No prediction given for the rare classes.)

## Prediction before src/test_broken_hypothesis.py (broken-flow hypothesis, 2017 only)
1. Verdict: only PARTLY supported.
2. Reason: in 2017 broken attacks were still detected 90-99%, so the models do not simply call all broken flows Benign; they use other features too.
3. The simple depth-3 tree might still use "no reply" as one cue for Benign.

## Prediction before src/hulk_pattern.py (2018 Hulk pattern, diagnosis only)
1. Flows like 2018 Hulk (0 replies, about 2 packets, very short) will be mostly Benign in the 2017 training data, maybe over 90%.
2. So the model learned this exact pattern as normal.
(No prediction given for the number of matching 2018 Hulk flows or for the model predictions.)
