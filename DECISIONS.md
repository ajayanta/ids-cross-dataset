# Decisions

## 2026-12-14: Binary classification for the main experiment
- **Decision:** Use binary classification (Benign vs Attack) for the main experiment.
- **Reason:** The 2018 test file contains only 2 attack types, and the main question is whether attacks are still detected on a new network.
- **Follow-up:** Report per-attack-type detection rates for 2018. Multi-class can be added later.

## 2026-12-14: Drop Destination Port from both datasets
- **Decision:** Drop Destination Port / Dst Port from both datasets.
- **Reason:** Many attacks hit specific ports, so a model could learn "port 80 = attack" instead of learning how traffic behaves. That shortcut might not hold on a new network.

## 2026-12-14: Keep -1 values in the Init_Win_bytes columns unchanged
- **Decision:** Leave the -1 values in the Init_Win_bytes columns as they are.
- **Reason:** They likely mean "no value recorded". Tree models (Random Forest, LightGBM) can treat -1 as its own group without any change.

## 2026-12-14: 2018 test set is the deduplicated data
- **Decision:** The main test uses the deduplicated 2018 data (591,873 rows). Testing on all flows (with duplicates) is an optional extra for later.
- **Reason:** Test-set duplicates don't cause leakage, but they change class weighting. The deduplicated set is the main one. This replaces the earlier pending plan to report both as equals.

## 2026-12-14: Finding 3: retrain without 6 shortcut features (4 from the paper, 2 by analogy)
- **Decision:** Retrain Random Forest and LightGBM without Init_Win_bytes_forward, Init_Win_bytes_backward, Fwd Header Length, Bwd Header Length, Total Fwd Packets and min_seg_size_forward (70 features left). Same split, same seed, same settings. Test on 2017 test, 2018 deduplicated and 2018 all flows.
- **Reason:** Engelen et al. (2021) found that models trained on CIC-IDS2017 learn shortcuts from features created by broken flows ("TCP appendices"). Four of the dropped features are named in that work: Fwd Header Length, Total Fwd Packets, min_seg_size_forward and Init_Win_bytes_forward.
- **Added by me, not from the paper:** Init_Win_bytes_backward and Bwd Header Length were added as the backward counterparts of the forward features, by analogy. They are not named in Engelen et al. and the choice was not based on 2018 data. Because the paper does not name them, a change in results cannot be credited to the paper's list alone; consider also running with only the four named features.
- **Rule for this experiment:** one-shot. Do not change the feature list after seeing 2018 results, because that would be tuning on 2018.

## 2026-12-14: Definition of a "broken flow"
- **Decision:** A flow is "broken" if it has zero total bytes (forward plus backward) or no backward packets. A flow that carries data has bytes and at least one backward packet.
- **Reason:** These flows carry no real exchange between client and server. They match the fragment and failed-connection problems described by Engelen et al. 2021.

## 2026-12-14: Rare labels are kept in full in the 300,000-row sample
- **Decision:** In the stratified 300,000-row sample, labels with fewer than 1,000 rows are kept in full (Heartbleed, Infiltration, SQL Injection, Web Attack XSS). The other labels are sampled at the same fraction (13.61%). This is the `--rare-below` argument of src/sample_split.py (default 1000).
- **Reason:** So very rare attack types don't disappear from training or testing.

## 2026-12-15: Sanity check that trains and tests on 2018 (exception to "2018 is test-only")
- **Decision:** Run src/sanity_2018.py: stratified 70/30 split of the deduplicated 2018 data, train Random Forest (100 trees) and LightGBM (defaults) on the 2018 train part, test on the 2018 test part. Same 76 features and Binary target as the main experiment. Output: results/sanity_2018.txt.
- **Reason:** To check that the cleaned 2018 data and the column mapping are learnable on their own. If the score is high, the 2017 -> 2018 failure is about the network difference, not a pipeline bug.
- **Limits:** This is an explicit, clearly labelled exception to the "2018 is test-only" rule. It must not change or replace any main result. Nothing from it is used to choose features or settings for the main experiment. Models are not saved.
- **Caveat:** A random split inside one file is an easy test (same network, same time window, near-duplicate flows), so a high score only shows the data is learnable. It does not show the model generalises.

## 2026-12-15: Repeat the main experiment with 5 seeds
- **Decision:** Run the main experiment with seeds 42, 1, 2, 3, 4 (src/multi_seed.py). For each seed, draw a new 300,000-row stratified sample and a new 70/30 split from cleaned 2017 (same method as src/sample_split.py), train Random Forest (100 trees) and LightGBM (defaults) on all 76 features, and test on the 2017 test split, 2018 deduplicated and 2018 all flows. Report macro-F1 and attack recall as mean ± standard deviation, plus per-class precision, recall and F1 for each seed. Output: results/multi_seed.txt.
- **Reason:** One seed could be lucky or unlucky. Five seeds show whether the results are stable.
- **Limits:** Everything is done in memory and nothing is saved over the seed-42 files or models. 2018 is used for testing only. The spread across seeds reflects different samples and splits of 2017 and different model randomness. It does not reflect a different 2018 test set, which is the same for every seed.

## 2026-12-15: Test the broken-flow hypothesis on 2017 only, with success criteria fixed in advance
- **Decision:** Run src/test_broken_hypothesis.py on the 2017 test split only (seed-42 split, saved seed-42 models; 2018 is not read). Output: results/broken_hypothesis.txt.
- **Hypothesis:** in 2017, broken flows (zero total bytes or no backward packets) are mostly Benign, so the models may have learned "broken-looking = normal".
- **Success criteria (written before running):** the hypothesis is SUPPORTED if (a) on the 2017 test split, attacks that are broken are detected clearly worse (more than 5 percentage points lower recall) than attacks that carry data, AND (b) a depth-3 decision tree trained on 2017 training data uses "no reply"-type features (e.g. Total Backward Packets, Total Length of Bwd Packets) to route flows toward Benign. Only one of the two = PARTLY SUPPORTED. Neither = NOT SUPPORTED.
- **How the criteria are made exact in code (my reading, fixed before running):** (a) is checked on all attack types pooled together and must hold for BOTH Random Forest and LightGBM. (b) counts as met if at least one Benign leaf of the tree is reached through a "<=" (low) split on one of these features: Total Backward Packets, Total Length of Bwd Packets, Bwd Packet Length Max/Min/Mean/Std, Avg Bwd Segment Size, Subflow Bwd Packets, Subflow Bwd Bytes, Bwd Packets/s.
- **Limit:** this only shows what the 2017 models learned. It cannot prove why they fail on 2018.

## 2026-12-15: Diagnose the "2018 Hulk pattern" against 2017 labels and the saved models
- **Decision:** Run src/hulk_pattern.py (diagnosis only: no training, no feature selection, nothing tuned). Output: results/hulk_pattern.txt.
- **Fixed pattern (not to be adjusted after seeing results):** Total Backward Packets = 0 AND Total Fwd Packets <= 3 AND Flow Duration < 100,000 microseconds (0.1 s). It comes from the typical 2018 Hulk flow (median 2 forward, 0 backward packets, 32 ms).
- **Success criteria (written before running):** the explanation is SUPPORTED if (a) at least 90% of 2017 training flows matching the pattern are Benign, AND (b) the saved seed-42 models predict Benign for at least 90% of 2018 Hulk flows matching the pattern. One of two = PARTLY SUPPORTED, neither = NOT SUPPORTED.
- **How the criteria are made exact in code (my reading):** (b) must hold for BOTH Random Forest and LightGBM. The 2018 Hulk flows are from the deduplicated 2018 data (main test set). Extra, not part of the verdict: predictions on matching 2017 test-split flows, because predictions on training flows are in-sample.
- **Reason:** Step 4 showed 2017 broken flows are not simply read as Benign. This tests the narrower idea that 2018 Hulk looks like a kind of 2017 Benign traffic the models never saw labelled as attack.
- **Limit:** The pattern was read from 2018 Hulk medians (2018 is used for testing and diagnosis only, never for training or tuning). So this explains the failure but is not a fair generalisation test, and it covers only the Hulk flows that match.
