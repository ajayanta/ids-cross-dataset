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

## Step 4: baseline models on 2017 (src/train.py)
- Done: ran `python src/train.py --seed 42`. Models saved in models/ (gitignored). Output: results/results_2017.txt.
- Results (held-out 2017 test split, 90,000 rows): macro-F1 Random Forest 0.9964, LightGBM 0.9977. Benign wrongly flagged as Attack: 0.06% for both.
- Weak spots: Bot detected only about 50% by both models (n=59). SQL Injection: RF 0.00%, LightGBM 83.33% (n=6). Infiltration 90.91% (n=11). Heartbleed 100% but n=3.
- Prediction check: macro-F1 was higher than guessed (0.97/0.98); LightGBM winning slightly was right; "rare attacks worst" was only partly right, because Bot (not rare) was worst.
- Next step: test both saved models, unchanged, on the deduplicated 2018 data (no refitting). Ask for your prediction first.

## Step 5: 2017-trained models tested on 2018 (src/test_2018.py)
- Done: ran `python src/test_2018.py` (no randomness, no refitting). Output: results/results_2018.txt. Test data: deduplicated 2018, 591,873 rows (446,619 Benign, 145,254 Attack).
- Result: macro-F1 Random Forest 0.4302, LightGBM 0.4301 (down from 0.9964 / 0.9977 on 2017). Both models call almost everything Benign. Attack recall: RF 0.01% (15 of 145,254), LightGBM 0%. DoS Hulk detected 0.01% / 0.00%; Slowhttptest 0% / 0% (n=55). Benign false alarms about 0%. A model that always says "Benign" would score about the same macro-F1.
- Bug check (looked at feature medians, no tuning): units and column mapping look consistent. The attack flows themselves differ: 2017 DoS Hulk median is 6 forward and 6 backward packets, about 354 bytes, 86 s duration; 2018 DoS Hulk median is 2 forward and 0 backward packets, 0 bytes, 32 ms. 2018 Benign also differs from 2017 Benign (e.g. min_seg_size_forward 32 vs 20).
- Prediction check: guessed 0.6-0.7, real is about 0.43, far worse. LightGBM "slightly better" was wrong in practice (tie, both failed). Slowhttptest worse than Hulk: not visible, both about 0%.
- Next step: decide what to do about it (see questions in chat); do NOT tune on 2018.

## Step 6: all-flows 2018 test and broken-flow check (src/test_2018_extras.py)
- Done: ran `python src/test_2018_extras.py` (test only, nothing fitted on 2018). Output: results/results_2018_extras.txt.
- Option 1 (2018 all flows, 1,048,574 rows, duplicates kept): macro-F1 RF 0.2997, LightGBM 0.2988. Same collapse (RF caught 498 of 601,802 attacks, LightGBM 0). So the failure is not caused by deduplication. Lower than 0.43 only because attacks are 57% of all flows (the always-Benign baseline scores lower).
- Broken-flow check (broken = zero bytes or no backward packets): 2018 deduplicated Hulk 82.4% broken (119,651 of 145,199), Slowhttptest 100% broken (all 55 have zero bytes); all flows: Hulk 94.5%, Slowhttptest 100%. Benign only 1.0% broken.
- Key result: the 25,548 deduplicated 2018 Hulk flows that DO carry data are detected 0.00% by both models. So broken flows are not the whole explanation.
- 2017 comparison: only 5.7% of 2017 Hulk is broken, and even broken 2017 attacks are detected 90-99%; 2017 attacks carrying data: 99.5% (RF) / 99.6% (LightGBM) detected.
- Prediction check: "many Hulk rows have zero bytes" was right (82%); "somewhat better on data-carrying flows" was wrong (0% too).
- Option 2 (feature-shift diagnosis, src/diagnose_shift.py): written, NOT yet run (waiting for your prediction). Diagnosis only: it will not select features or retrain.

## Step 7: feature-shift diagnosis (src/diagnose_shift.py)
- Done: ran `python src/diagnose_shift.py` (analysis only, nothing trained or tuned). Output: results/diagnose_shift.txt.
- Most important 2017-model features: Init_Win_bytes_forward (9.6%), Bwd Packet Length Std (7.2%), Init_Win_bytes_backward (6.9%), Bwd Packet Length Mean, Packet Length Std/Variance, Average Packet Size, Bwd Packet Length Max, Total Length of Bwd Packets.
- Result with the "outside the 2017 1-99% range" measure: Benign 0 of 76 features over 50% outside; Hulk (all) 2 of 76 (Fwd IAT Min 66.7%, Flow IAT Min 82.0%); Hulk carrying data 0 of 76. Almost all top features show about 0% outside.
- Limitation of this measure: the 2017 Hulk range is very wide (e.g. Bwd Packet Length Max up to 5792), so 2018 values still fall "inside" it even when they sit far from the typical 2017 value. The medians show the real change: 2017 Hulk median Bwd Packet Length Mean 1932, Max 5792, Total Bwd bytes 11,600; 2018 Hulk median is 0 for all (broken flows). Hulk carrying data: 2018 median 234 / 935 / 935. Init_Win_bytes_forward 251 (2017) vs 26,880 (2018 Hulk carrying data).
- Prediction check: "top features changed most for Hulk, over 50% outside" was NOT supported by this measure. "Benign changes less" was true by this measure but Benign medians also shift (Packet Length Std 35 vs 317, Max Packet Length 111 vs 935).
- Next step: (a) add a better shift measure (e.g. KS statistic) before drawing conclusions; (b) decide with you whether to try any 2017-only robustness experiment.

## Step 8: README charts (src/make_charts.py)
- Done: wrote and ran `python src/make_charts.py`. It reads all numbers from results/*.txt (none typed by hand) and saves results/figures/headline.png, broken_flows.png, hulk_features.png. results/figures/ is tracked in git.
- Charts: (1) macro-F1 of both models on 2017 test, 2018 deduplicated, 2018 all flows, with the always-Benign baseline; (2) % of broken flows, Benign vs Hulk, 2017 vs 2018; (3) medians of three backward-size features for 2017 Hulk, 2018 Hulk (all), 2018 Hulk with data (log scale).
- Hypothesis logged in notes.md (not proven): 2017 had more broken Benign (15.1%) than broken Hulk (5.7%), 2018 flips (1.0% vs 82.4%), so the model may have learned "broken-looking = normal".
- Next step: write the README, or test the hypothesis with a 2017-only check (ask for your prediction first).

## Step 9: Finding 3, retrain without 6 shortcut features (src/train_no_shortcuts.py)
- Done: ran `python src/train_no_shortcuts.py --seed 42`. Output: results/results_no_shortcuts.txt, results/figures/no_shortcuts_comparison.png, models/*_no_shortcuts.joblib (gitignored). Dropped: Init_Win_bytes_forward/backward, Fwd/Bwd Header Length, Total Fwd Packets, min_seg_size_forward (4 named by Engelen et al. 2021, 2 added by analogy; see DECISIONS.md). 70 features left. One-shot, nothing tuned on 2018.
- macro-F1 (all 76 features -> 70 features): 2017 test RF 0.9964 -> 0.9948, LightGBM 0.9977 -> 0.9950. 2018 deduplicated RF 0.4302 -> 0.4308, LightGBM 0.4301 -> 0.4301. 2018 all flows RF 0.2997 -> 0.3115, LightGBM 0.2988 -> 0.2988.
- 2018 attack detection is still near zero: RF caught 114 of 145,254 (deduplicated) and 6,933 of 601,802 (all flows; Hulk 1.50%); LightGBM caught 0 in both. Slowhttptest 0%.
- 2017 side effects: Bot with LightGBM 49% -> 34%, SQL Injection LightGBM 83% -> 17% (tiny n=59 and n=6).
- Reading: removing these 6 features cost little on 2017 and gave almost no help on 2018, so they are not the main reason for the failure. Not proven what is; other features can still encode "broken flow" (e.g. byte and packet lengths).
- Prediction check: 2017 "barely changes, about 0.99": right. 2018 "improves a little, about 0.5": wrong on the number (no real improvement). LightGBM "slightly better": mixed (a hair higher on 2017; on 2018 RF caught a few attacks, LightGBM none).
- Next step: decide with you (do NOT re-pick features after seeing 2018). Options: run the "only the 4 named features" variant, check the broken-flow hypothesis on 2017 only, or write the README.

## Step 10: README (written and committed 2026-12-14)
- Done: wrote README.md with the headline, three findings, data sources, method, detailed result tables, charts, limitations, related work, next steps and how to run. All numbers come from results/*.txt. Later commits fixed wording, added Kaggle sources and Mac/Linux setup, and marked the time-gap note as unverified.
- Next step: position the findings against prior work in the README (see Step 11).

## Step 11: position findings against prior work (README.md)
- Done: added an AI-assisted-sprint note near the top, a sentence in Key findings linking to earlier reports, two Related work entries (arXiv 2402.10974; Verkerken et al. 2022) and a Limitations bullet on possible 2018 label errors. No numbers changed.
- Plan for today (not started): (2) sanity check, train and test on 2018, kept separate from the main results; (3) repeat the main experiment with 5 seeds; (4) test the broken-flow hypothesis on 2017 only; (5) update README and charts.

## Step 12: sanity check, train and test on 2018 (src/sanity_2018.py)
- Done: ran `python src/sanity_2018.py --seed 42`. Output: results/sanity_2018.txt. Labelled exception to "2018 is test-only" (see DECISIONS.md). Not part of the main experiment; no models saved; nothing from it is used to choose features or settings.
- Method: deduplicated 2018 (591,873 rows), stratified 70/30 split by Label (414,311 train / 177,562 test), same 76 features, Binary target, Random Forest (100 trees) and LightGBM (defaults).
- Result: macro-F1 1.0000 for both (RF made 5 false alarms out of 133,986 Benign; LightGBM made 0 errors). DoS Hulk detected 100.00% (n=43,560), Slowhttptest 100.00% (n=16 test rows, 39 train).
- Reading: the cleaned 2018 data and the column mapping are learnable, so the 2017 -> 2018 collapse (macro-F1 about 0.43) is not a pipeline bug. It is about the network difference. Caveat: a random split inside one file is an easy test (same network, same short time windows, near-twin flows), so a perfect score shows learnability, not generalisation. Slowhttptest rests on 16 test rows.
- Prediction check: "above 0.98 macro-F1" was right (real: 1.0000).
- Hiccup: first run failed with MemoryError on importing LightGBM (Windows virtual memory almost full); worked after memory was freed. Also fixed the script's caveat line to compute Slowhttptest counts from the data (39/16, not 38/17).
- Next step: Step 3 of today's plan, repeat the main experiment with 5 seeds (ask for your prediction first).

## Step 13: repeat the main experiment with 5 seeds (src/multi_seed.py)
- Done: ran `python src/multi_seed.py --seeds 42 1 2 3 4` (215 s). Output: results/multi_seed.txt. Design logged in DECISIONS.md. New 300k sample + new 70/30 split per seed, in memory; no seed-42 files or models overwritten. 2018 used for testing only.
- Check: the seed-42 numbers match the earlier results exactly (2017 macro-F1 RF 0.9964, LightGBM 0.9977; 2018 deduplicated 0.4302 / 0.4301; 2018 all flows 0.2997 / 0.2988), so the new script reproduces the original pipeline.
- Results (mean ± std over 5 seeds, macro-F1): 2017 test RF 0.9963 ± 0.0002, LightGBM 0.9979 ± 0.0002. 2018 deduplicated RF 0.4308 ± 0.0005, LightGBM 0.4303 ± 0.0003. 2018 all flows RF 0.3042 ± 0.0033, LightGBM 0.2988 ± 0.0001.
- Attack recall: 2017 test RF 99.11%, LightGBM 99.54%. 2018 deduplicated RF 0.07% ± 0.04, LightGBM 0.02% ± 0.03 (best single seed caught 161 of 145,254 flows). 2018 all flows RF 0.48% ± 0.30, LightGBM 0.00%.
- Reading: the collapse is stable. No seed got lucky. The only visible seed effect is that Random Forest catches a handful of 2018 attacks in some seeds (62 to 161 of 145,254) and LightGBM catches 0 to 86. Both are still essentially zero.
- Prediction check: all three parts right (2017 about 0.996 with tiny variation; 2018 near 0.43 every seed; Attack recall near 0% on 2018 and above 99% on 2017 for every seed).
- Caveat: the seeds vary the 2017 sample, split and model randomness only. The 2018 test set is the same every time, so this shows training-side stability, not stability across different 2018 data.
- Next step: Step 4 of today's plan, test the broken-flow hypothesis on 2017 only (ask for your prediction first), then update the README and charts.

## Step 14: broken-flow hypothesis, 2017 only (src/test_broken_hypothesis.py)
- Done: ran `python src/test_broken_hypothesis.py --seed 42`. Output: results/broken_hypothesis.txt. 2017 test split only (90,000 rows); saved seed-42 models; 2018 not read. Criteria were fixed in DECISIONS.md before running.
- Premise holds: 80.0% of broken 2017 test flows are Benign (11,452 of 14,322). 15.1% of Benign is broken, 20.6% of attacks is broken (DDoS 36%, Slowhttptest 58%, Web Attack Brute Force 92%, XSS 97%; Hulk only 5.7%).
- Criterion (a) NOT MET: attack recall on broken vs data-carrying flows is RF 97.53% vs 99.53% (gap 2.00 pp), LightGBM 99.20% vs 99.64% (gap 0.44 pp). Both far below the 5 pp threshold. Per type, Hulk RF is 90.25% vs 99.97%, and SSH-Patator RF 55.6% vs 99.2% (n=9), but these are small or single-model effects. Broken Benign flows get a false-alarm rate of 0.28% (RF), so the models do not call all broken flows Benign.
- Criterion (b) MET, but weakly: the depth-3 tree (macro-F1 0.9535) has 3 Benign leaves reached through a low "no reply" feature. Honest reading: only one leaf is a real no-reply cue (Bwd Packets/s <= 0.03 and Total Fwd Packets <= 3.5: 14,554 Benign vs 853 Attack). The other two sit on the "Bwd Packets/s > 0.03" side, i.e. flows WITH replies, and are counted only because the path also contains Bwd Packet Length Std <= 1495. My loose code rule let them count (see below).
- Verdict: PARTLY SUPPORTED (as predicted).
- Reading: on 2017 the models do NOT use "broken = normal" as a rule. Broken attacks are still caught 97-99% because other features identify them. So this hypothesis cannot be the main explanation for the 2018 collapse. What remains open: 2018 Hulk flows are broken in a different way (2 forward, 0 backward packets, 32 ms) from the 2017 broken ones, and the 2017 models never saw that pattern. That is not tested here.
- Prediction check: "partly supported" right; "broken attacks still detected 90-99%" right (97.5-99.2%); "tree may use no-reply as one cue" right but only weakly.
- Next step: update README and charts with Steps 12-14 (sanity check, 5 seeds, this result). Possible follow-up needing a design decision from you: tighten criterion (b), or look at which 2017 flows look like 2018 Hulk (0 backward packets, very short).

## Step 15: the "2018 Hulk pattern" in 2017 data (src/hulk_pattern.py)
- Done: ran `python src/hulk_pattern.py` (diagnosis only, nothing trained or tuned, no randomness). Output: results/hulk_pattern.txt. Pattern and criteria fixed in DECISIONS.md before running: 0 backward packets, at most 3 forward packets, duration under 0.1 s.
- Criterion (a) MET: 11,235 of 210,000 2017 training flows (5.3%) match; 97.8% of them are Benign (10,993). Attacks inside the pattern: DoS Hulk 207, XSS 14, FTP-Patator 8, GoldenEye 5, SSH-Patator 3, DDoS 3, Infiltration 2. 6.2% of all 2017 Benign training flows match.
- Criterion (b) MET: 114,787 of 145,199 deduplicated 2018 Hulk flows (79.1%) match. Random Forest predicts Benign for 99.99% of them, LightGBM for 100.00%.
- Verdict: SUPPORTED. Most of the 2018 Hulk failure sits in flows that look, on these three features, like a very common kind of 2017 Benign flow.
- Important nuance (not a rule the model follows blindly): the 2017 models can still separate attacks inside this pattern. On the 2017 test split, matching Hulk flows are predicted Benign only 6.9% (LightGBM) and 50% (Random Forest, n=72); LightGBM catches 0 of 9 GoldenEye as Benign. So the pattern is not a pure "Benign" shortcut. The 2018 Hulk flows in the pattern must differ from the 2017 Hulk flows in the pattern on OTHER features, and this script does not show which. Also small n for most attack types (2 to 14 training flows).
- Reading: the explanation "2018 Hulk looks like normal 2017 traffic" is supported for 79% of 2018 Hulk. It does not cover the other 21% (about 30,000 flows), which are also missed (Step 6: data-carrying Hulk detected 0%).
- Prediction check: ">90% Benign in the 2017 training data": right (97.8%). "The model learned this exact pattern as normal": mostly right for 2018, but partly too strong, because LightGBM still catches 2017 Hulk with this pattern.
- Next step: update README and charts (Steps 12-15). Possible follow-up needing a design decision from you: compare matching 2017 Hulk vs matching 2018 Hulk on other features (diagnosis only), and look at the 21% of 2018 Hulk outside the pattern.

## Step 16: README and charts updated with Steps 12-15 (src/make_charts.py)
- Done: rewrote Key findings (short summary, Finding 1 with 5-seed means ± std, sanity check, Findings 2-3, broken-flow hypothesis, Finding 4 last). Added detailed-result sections for the five seeds, sanity check, broken-flow test and Hulk pattern. Updated Limitations, Next steps, How to run and the progress log.
- Charts: headline.png now shows 5-seed means with ±1 std whiskers; new hulk_pattern.png (label mix of matching 2017 training flows; share of 2018 Hulk matching and predicted Benign). make_charts.py reads the numbers from results/multi_seed.txt and results/hulk_pattern.txt; none typed by hand.
- Wording choices: the unexplained 20.9% of 2018 Hulk is called "outside the pattern" (about 30,400 flows), not "data-carrying" (25,548 flows; a different, overlapping set). The pattern is described as matching 79.1% of 2018 Hulk flows, not as "explaining 79% of the failure".
- Next step: compare 2017 and 2018 Hulk flows inside the pattern on all other features (diagnosis only; ask for your prediction first), then look at the 20.9% outside the pattern.

