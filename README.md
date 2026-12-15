# Does an intrusion detector survive a new network?

**Random Forest and LightGBM detectors trained on CIC-IDS2017 score a macro-F1 of 0.996–0.998 on held-out 2017 data, but only 0.43 on CSE-CIC-IDS2018, which is the same score as a model that always answers "Benign".**

Built as an intensive short project in December 2026 using AI-assisted coding (Claude Code). Research design, decisions and analysis are my own. Work is ongoing; see Next steps.

![Macro-F1 of both models on three test sets](results/figures/headline.png)

## The question

An intrusion detector is a program that looks at network traffic and flags attacks. Researchers usually train and test it on data from the same network, and the scores look excellent. But a detector that is used in the real world meets traffic from a different network, with different users, tools and settings. This project trains detectors on one public dataset (CIC-IDS2017) and tests them, unchanged, on another (CSE-CIC-IDS2018) to measure how much they lose.

## Key findings

This confirms earlier reports that models trained on CIC-IDS2017 generalise poorly to CSE-CIC-IDS2018; this project adds a closer look at duplicates, broken flows and shortcut features.

**In short:** detectors that are near-perfect on CIC-IDS2017 (macro-F1 ≈ 0.997) collapse to the level of always predicting Benign on CSE-CIC-IDS2018 (≈ 0.43), stable across 5 seeds. Each network is easy on its own (2018 → 2018 scores 1.0), so the problem is moving between networks. 79% of 2018 DoS Hulk flows, which both models almost never flag, match a simple pattern (no reply, ≤ 3 forward packets, < 0.1 s) that is 97.8% Benign in the 2017 training data.

**Finding 1: Near-perfect on 2017, a collapse on 2018 (stable across 5 seeds).**
- I repeated the whole experiment with 5 seeds (a new 300,000-flow sample, a new train/test split and new model randomness each time). Numbers below are mean ± standard deviation.
- On a held-out 2017 test split, macro-F1 is 0.9963 ± 0.0002 (Random Forest) and 0.9979 ± 0.0002 (LightGBM).
- On the deduplicated 2018 test set (591,873 flows), macro-F1 is 0.4308 ± 0.0005 and 0.4303 ± 0.0003. Attack recall is 0.07% ± 0.04 (Random Forest) and 0.02% ± 0.03 (LightGBM). The best single seed flagged 161 of the 145,254 attacks.
- A model that always says "Benign" scores 0.4301 on this set, so the detectors are no better than not looking at all.
- Using all 1,048,574 flows of the 2018 file, duplicates included, gives the same collapse (0.3042 ± 0.0033 and 0.2988 ± 0.0001). So removing duplicates is not the cause.
- Limit: the seeds change the 2017 sample, the split and the model randomness. The 2018 test set is the same every time, so this shows the result is stable on the training side, not across different 2018 data.

**Sanity check: each network is easy on its own; the problem is moving between them.**
- I trained both models on 2018 and tested them on a held-out part of 2018. macro-F1 is 1.0000 for both, and DoS Hulk and Slowhttptest are detected 100.00% of the time.
- So the cleaned 2018 data and my column matching are fine, and the 2017 to 2018 failure is not a pipeline bug.
- Caveat: a random split inside one file is an easy test (same network, same time window, near-twin flows). A perfect score shows the data can be learned, not that the model generalises. This is a labelled exception to "2018 is test-only"; nothing from it feeds the main experiment.

**Finding 2: Most 2018 Hulk flows are broken, but even the ones that carry data are missed.**
- I call a flow "broken" if it has zero bytes or no reply packets. 82.4% of deduplicated 2018 DoS Hulk flows are broken, against 5.7% of 2017 DoS Hulk flows in the 2017 test split.
- Even the 25,548 2018 Hulk flows that do carry data are detected 0.00% of the time by both models. 2017 Hulk flows that carry data are detected 99.97% (Random Forest) and 100.00% (LightGBM) of the time.
- A typical 2017 Hulk flow gets large server replies (median Bwd Packet Length Mean 1,932). A typical 2018 Hulk flow gets none (median 0). Benign traffic also looks different between the two networks (for example, median Packet Length Std is 35 in 2017 and 317 in 2018).

**Finding 3: Removing six known shortcut features doesn't help.**
- Engelen et al. (2021) report that models on CIC-IDS2017 can learn shortcuts from broken flows ("TCP appendices"). I removed six features: four named in that work (Fwd Header Length, Total Fwd Packets, min_seg_size_forward, Init_Win_bytes_forward) and two I added by analogy as their backward counterparts (Init_Win_bytes_backward, Bwd Header Length). The choice did not use 2018 data.
- On 2017, macro-F1 dropped by only 0.0016 (Random Forest) and 0.0027 (LightGBM). On 2018 deduplicated it stayed at 0.4308 (Random Forest) and 0.4301 (LightGBM). So these features are not the main cause of the failure. This run used seed 42 only.

**Broken-flow hypothesis: only partly supported, and not the main explanation.**
- The idea: in 2017, broken flows are mostly Benign (15.1% of Benign flows are broken, against 5.7% of Hulk), so the models may have learned "broken-looking means normal". I fixed the success criteria in DECISIONS.md before running the test, on 2017 data only.
- The premise holds: 80.0% of broken 2017 test flows are Benign.
- But the models do not use it as a rule. Broken 2017 attacks are still caught 97.53% (Random Forest) and 99.20% (LightGBM) of the time, against 99.53% and 99.64% for attacks that carry data. The gap (2.00 and 0.44 percentage points) is far below the 5-point threshold I set.
- A small decision tree trained on 2017 does send some flows to Benign through a "no reply" feature, but only weakly: just one of its three qualifying leaves is a real no-reply cue.
- Verdict: PARTLY SUPPORTED. It cannot be the main reason for the 2018 collapse. What is left open is that 2018 Hulk flows are broken in a different way (2 forward packets, 0 backward, 32 ms) from the broken 2017 flows, which the models never saw. Finding 4, next, looks at exactly that.

**Finding 4: 79% of 2018 Hulk flows match a simple pattern that is almost all Benign in 2017.**
- The pattern is: 0 backward packets, at most 3 forward packets, and a duration under 0.1 seconds. In the 2017 training data, 97.8% of flows matching it are Benign (10,993 of 11,235).
- 114,787 of the 145,199 deduplicated 2018 Hulk flows (79.1%) match it. Random Forest calls 99.99% of them Benign and LightGBM calls 100.00% Benign.
- So most of the failure sits in flows that look, on these three features, like a very common kind of 2017 Benign flow.
- Limit 1: I read the pattern from the typical 2018 Hulk flow (its medians), so this explains the failure but is not a fair generalisation test.
- Limit 2: it is not a rule the models follow blindly. On the 2017 test split, matching Hulk flows are called Benign only 6.9% of the time by LightGBM (50% by Random Forest, from just 72 flows). The 2018 Hulk flows in the pattern must differ from the 2017 ones on other features, and I have not checked which.
- Limit 3: the other 20.9% of 2018 Hulk flows (about 30,400) do not match the pattern and are also missed. They are not explained yet.

## Data

| | CIC-IDS2017 (training) | CSE-CIC-IDS2018 (test only) |
|---|---|---|
| Source | [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) | [CSE-CIC-IDS2018](https://www.unb.ca/cic/datasets/ids-2018.html) (also on [AWS](https://registry.opendata.aws/cse-cic-ids2018/)) |
| Files used | All 8 `MachineLearningCSV` files (Monday to Friday) | One day: `Friday-16-02-2018_TrafficForML_CICFlowMeter.csv` (16 Feb 2018) |
| Rows read | 2,830,743 | 1,048,575 (one is a repeated header line) |
| Labels | 15 (about 80% Benign) | 3: Benign, DoS Hulk, DoS SlowHTTPTest |

Both datasets were created by the Canadian Institute for Cybersecurity (CIC). The dataset paper is Sharafaldin, Lashkari and Ghorbani (2018), "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

Both datasets were downloaded from Kaggle copies, not from the official sites: CIC-IDS2017 from [this Kaggle dataset](https://www.kaggle.com/datasets/shadman1028/cicids2017-official-flow-feature-csv-files) and CSE-CIC-IDS2018 from [this Kaggle dataset](https://www.kaggle.com/datasets/towhidultonmoy/cicids2018). The 2018 file was not compared byte for byte with the official AWS file.

Raw files are large and not stored in this repository. Put them in `data/raw/2017/` and `data/raw/2018/`.

## Method

1. **Cleaning** (`src/clean.py`). Both datasets use different column names for the same measurements, so I matched them by name into **76 shared features**. Each dataset was cleaned on its own.
   - I dropped **Destination Port** in both. Many attacks hit specific ports, so a model could learn "port 80 means attack" instead of how the traffic behaves, and that shortcut might not hold on a new network.
   - I removed rows with missing or infinite values (2,867 in 2017, 1 in 2018) and exact duplicate rows (628,872 in 2017, 456,701 in 2018).
   - I kept negative values. Most are -1 in the Init_Win_bytes columns, which likely means "no value recorded". Tree models can use -1 as its own group.
   - Final sizes: 2,199,004 flows in 2017 (1,862,527 Benign, 336,477 Attack) and 591,873 in 2018 (446,619 Benign, 145,254 Attack).
2. **Binary task.** The target is Benign vs Attack, because the 2018 file has only two attack types. Per-attack-type detection rates are reported too.
3. **Sample and split** (`src/sample_split.py`). I took a stratified sample of 300,000 flows from cleaned 2017 (stratified means each label keeps its share). Labels with fewer than 1,000 flows (Heartbleed, Infiltration, SQL Injection, Web Attack XSS) were kept completely. The sample was split 70/30, again stratified: 210,000 train (177,498 Benign, 32,502 Attack) and 90,000 test (76,071 Benign, 13,929 Attack). Seed 42.
4. **Models** (`src/train.py`). Random Forest with 100 trees and LightGBM with default settings, both seed 42, trained on the 70% train split only.
5. **Testing on 2018.** The saved models are applied unchanged. Nothing is fitted, scaled or tuned on 2018 data.
6. **Metric.** The main metric is **macro-F1**: the F1 score of each class (Benign, Attack), averaged with equal weight. **Precision** is how many flagged flows are really attacks, **recall** is how many real attacks get flagged, and **F1** combines the two. Accuracy is misleading here: on 2018, 75% of flows are Benign, so a model that never flags anything gets 75% accuracy. Macro-F1 punishes that.

## Detailed results

### Macro-F1 and per-class results, all 76 features

| Test set | Model | macro-F1 | Benign P / R / F1 | Attack P / R / F1 |
|---|---|---|---|---|
| 2017 test | Random Forest | 0.9964 | 0.9984 / 0.9994 / 0.9989 | 0.9965 / 0.9912 / 0.9938 |
| 2017 test | LightGBM | 0.9977 | 0.9992 / 0.9994 / 0.9993 | 0.9968 / 0.9955 / 0.9961 |
| 2018 deduplicated | Random Forest | 0.4302 | 0.7546 / 1.0000 / 0.8601 | 0.6818 / 0.0001 / 0.0002 |
| 2018 deduplicated | LightGBM | 0.4301 | 0.7546 / 1.0000 / 0.8601 | 0.0000 / 0.0000 / 0.0000 |
| 2018 all flows | Random Forest | 0.2997 | 0.4263 / 1.0000 / 0.5977 | 0.9822 / 0.0008 / 0.0017 |
| 2018 all flows | LightGBM | 0.2988 | 0.4261 / 1.0000 / 0.5975 | 0.0000 / 0.0000 / 0.0000 |

P = precision, R = recall.

### Detection rate per attack type (% flagged as Attack)

| Attack type | 2017 test, Random Forest | 2017 test, LightGBM | n |
|---|---|---|---|
| DDoS | 99.79% | 99.81% | 5,228 |
| DoS Hulk | 99.42% | 99.93% | 7,060 |
| DoS GoldenEye | 98.57% | 99.29% | 420 |
| DoS Slowhttptest | 96.26% | 99.07% | 214 |
| DoS slowloris | 100.00% | 100.00% | 220 |
| FTP-Patator | 100.00% | 100.00% | 242 |
| SSH-Patator | 96.18% | 96.95% | 131 |
| PortScan | 96.25% | 98.75% | 80 |
| Web Attack - Brute Force | 93.33% | 98.33% | 60 |
| Web Attack - XSS | 95.38% | 97.44% | 195 |
| Web Attack - Sql Injection | 0.00% | 83.33% | 6 |
| Bot | 50.85% | 49.15% | 59 |
| Infiltration | 90.91% | 90.91% | 11 |
| Heartbleed | 100.00% | 100.00% | 3 |

Benign flows wrongly flagged as Attack: 0.06% for both models.

| 2018 attack type | Deduplicated (RF / LightGBM) | n | All flows (RF / LightGBM) | n |
|---|---|---|---|---|
| DoS Hulk | 0.01% / 0.00% | 145,199 | 0.11% / 0.00% | 461,912 |
| DoS Slowhttptest | 0.00% / 0.00% | 55 | 0.00% / 0.00% | 139,890 |

### Broken flows (Finding 2)

![Share of broken flows](results/figures/broken_flows.png)

Broken means zero total bytes or no backward packets. In the 2017 test split, 11,452 of 76,071 Benign flows (15.1%) and 400 of 7,060 Hulk flows (5.7%) are broken. In deduplicated 2018, 4,307 of 446,619 Benign flows (1.0%) and 119,651 of 145,199 Hulk flows (82.4%) are broken. All 55 Slowhttptest flows have zero bytes.

| Hulk flows | 2018 detected (RF / LightGBM) | 2017 detected (RF / LightGBM) |
|---|---|---|
| Broken | 0.01% / 0.00% (n=119,651) | 90.25% / 98.75% (n=400) |
| Carrying data | 0.00% / 0.00% (n=25,548) | 99.97% / 100.00% (n=6,660) |

![Typical Hulk flows in 2017 and 2018](results/figures/hulk_features.png)

Median values of three backward-size features (log scale, so 0 sits on the baseline):

| Feature (median) | 2017 Hulk | 2018 Hulk (all) | 2018 Hulk with data |
|---|---|---|---|
| Bwd Packet Length Mean | 1,932 | 0 | 233.8 |
| Bwd Packet Length Max | 5,792 | 0 | 935 |
| Total Length of Bwd Packets | 11,600 | 0 | 935 |

The features the 2017 models rely on most, by share of model importance (the average of the Random Forest and LightGBM importances, each scaled to sum to 1), are Init_Win_bytes_forward (9.6%), Bwd Packet Length Std (7.2%) and Init_Win_bytes_backward (6.9%). A measure of "how often a 2018 value falls outside the 2017 range" turned out too weak, because 2017 values are very spread out, so I rely on the medians above. See `results/diagnose_shift.txt`.

### Removing the six shortcut features (Finding 3)

![All features vs no shortcut features](results/figures/no_shortcuts_comparison.png)

| Test set | Model | macro-F1, 76 features | macro-F1, 70 features |
|---|---|---|---|
| 2017 test | Random Forest | 0.9964 | 0.9948 |
| 2017 test | LightGBM | 0.9977 | 0.9950 |
| 2018 deduplicated | Random Forest | 0.4302 | 0.4308 |
| 2018 deduplicated | LightGBM | 0.4301 | 0.4301 |
| 2018 all flows | Random Forest | 0.2997 | 0.3115 |
| 2018 all flows | LightGBM | 0.2988 | 0.2988 |

Without the six features, Random Forest flags 114 of 145,254 deduplicated 2018 attacks and 6,933 of 601,802 attacks in the all-flows set (1.50% of Hulk). LightGBM flags none. Full per-class numbers are in `results/results_no_shortcuts.txt`.

### Five seeds (Finding 1)

![Macro-F1, mean of 5 seeds](results/figures/headline.png)

Seeds 42, 1, 2, 3 and 4. Mean ± standard deviation of the 5 seeds. The seed-42 run reproduces the earlier single-seed numbers exactly. Full per-seed tables are in `results/multi_seed.txt`.

| Test set | Model | macro-F1 | Attack recall |
|---|---|---|---|
| 2017 test | Random Forest | 0.9963 ± 0.0002 | 99.11% ± 0.06 |
| 2017 test | LightGBM | 0.9979 ± 0.0002 | 99.54% ± 0.03 |
| 2018 deduplicated | Random Forest | 0.4308 ± 0.0005 | 0.07% ± 0.04 |
| 2018 deduplicated | LightGBM | 0.4303 ± 0.0003 | 0.02% ± 0.03 |
| 2018 all flows | Random Forest | 0.3042 ± 0.0033 | 0.48% ± 0.30 |
| 2018 all flows | LightGBM | 0.2988 ± 0.0001 | 0.00% ± 0.01 |

Across seeds, Random Forest flagged 62 to 161 of the 145,254 deduplicated 2018 attacks and LightGBM flagged 0 to 86. Both are essentially zero.

### Sanity check: train and test on 2018

Deduplicated 2018, stratified 70/30 split (414,311 train, 177,562 test), same 76 features, seed 42. Output: `results/sanity_2018.txt`.

| Model | macro-F1 | Benign false alarms | DoS Hulk detected | Slowhttptest detected |
|---|---|---|---|---|
| Random Forest | 1.0000 | 5 of 133,986 | 100.00% (n=43,560) | 100.00% (n=16) |
| LightGBM | 1.0000 | 0 of 133,986 | 100.00% (n=43,560) | 100.00% (n=16) |

Slowhttptest rests on 16 test flows, so it is a weak estimate. The caveat is in Key findings.

### Broken-flow hypothesis test (2017 only)

2017 test split (90,000 flows), saved seed-42 models, 2018 not read. Output: `results/broken_hypothesis.txt`.

| Attack recall | Broken flows | Flows carrying data | Gap |
|---|---|---|---|
| All attacks, Random Forest | 97.53% (n=2,870) | 99.53% (n=11,059) | 2.00 points |
| All attacks, LightGBM | 99.20% (n=2,870) | 99.64% (n=11,059) | 0.44 points |
| DoS Hulk, Random Forest | 90.25% (n=400) | 99.97% (n=6,660) | 9.72 points |
| DoS Hulk, LightGBM | 98.75% (n=400) | 100.00% (n=6,660) | 1.25 points |

Benign flows wrongly flagged as Attack: 0.28% of broken ones and 0.02% of data-carrying ones (Random Forest); 0.24% and 0.03% (LightGBM).

| Criterion (fixed before running) | Result |
|---|---|
| (a) Broken attacks detected more than 5 points worse than data-carrying attacks, for both models | Not met (2.00 and 0.44 points) |
| (b) A depth-3 decision tree sends flows to Benign through a low "no reply" feature | Met, weakly (3 leaves count, but only one is a true no-reply cue; my code rule was looser than I intended) |
| Verdict | Partly supported |

Per-type gaps exist for small groups (for example SSH-Patator with Random Forest, 55.6% broken against 99.2% with data, on 9 broken flows), but they are small samples and not seen in both models.

### The 2018 Hulk pattern (Finding 4)

![Hulk pattern](results/figures/hulk_pattern.png)

Pattern and success criteria fixed in DECISIONS.md before running: Total Backward Packets = 0, Total Fwd Packets <= 3, Flow Duration < 0.1 s. Nothing was trained or tuned. Output: `results/hulk_pattern.txt`.

| Check | Result |
|---|---|
| 2017 training flows matching the pattern | 11,235 of 210,000 (5.3%) |
| ...of which Benign | 10,993 (97.8%) |
| ...of which DoS Hulk | 207 (1.8%) |
| 2018 deduplicated Hulk flows matching the pattern | 114,787 of 145,199 (79.1%) |
| ...predicted Benign by Random Forest | 99.99% |
| ...predicted Benign by LightGBM | 100.00% |
| Verdict (both criteria met) | Supported |

On the 2017 test split (flows the models did not train on), matching flows are still separated: DoS Hulk is called Benign 50.00% (Random Forest, n=72) and 6.94% (LightGBM) of the time. Most attack types here have only 1 to 14 matching flows, so those rates are rough.

## Limitations

- The 2018 file is probably cut short. It has exactly 1,048,576 lines, which is Excel's row limit and it is not in time order. It is probably a partial slice of that day.
- Only one 2018 day and only two attack types (DoS Hulk and DoS SlowHTTPTest) are used, so the results say little about other attacks.
- After removing duplicates, DoS Slowhttptest has only 55 flows in 2018, and all are broken (zero bytes). Its detection rate is a weak estimate.
- Some 2017 classes are too small to judge: Heartbleed (3 test flows), SQL Injection (6) and Infiltration (11).
- The 5 seeds change only the 2017 sample, split and model randomness. The 2018 test set is the same in every seed, so the stability shown is on the training side only. Finding 3 (six features removed) was run with seed 42 only.
- The diagnosis is descriptive, not causal. It shows that the traffic differs between networks, not which difference causes the failure.
- The Hulk pattern explains the failure for 79.1% of 2018 Hulk flows. The other 20.9% (about 30,400 flows, not the same set as the 25,548 data-carrying flows) are also missed and remain unexplained.
- The Hulk pattern was read from 2018 medians, so it describes the failure but is not a generalisation test. The pattern thresholds were fixed before the models were checked against it.
- The sanity check (train and test inside 2018) is an easy test and says nothing about generalisation.
- Some 2018 attack labels may be wrong: 82% of DoS Hulk flows carry no data, and prior work reports DoS labelling errors in CSE-CIC-IDS2018.

## Related work

- Sharafaldin, Lashkari and Ghorbani (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization.* ICISSP 2018. The paper behind the CIC datasets.
- Engelen, Rimmer and Joosen (2021). *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study.* They found flow-construction errors ("TCP appendices") and labelling problems in CIC-IDS2017.
- Liu, Engelen, Lynar, Essam and Joosen (2022). *Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018.* IEEE CNS 2022, pp. 254-262. DOI: [10.1109/CNS56114.2022.9947235](https://doi.org/10.1109/CNS56114.2022.9947235).
- Leevy and Khoshgoftaar (2020). *A survey and analysis of intrusion detection models based on CSE-CIC-IDS2018 Big Data.* Journal of Big Data. DOI: [10.1186/s40537-020-00382-x](https://doi.org/10.1186/s40537-020-00382-x).
- *On the Cross-Dataset Generalization of Machine Learning for Network Intrusion Detection.* arXiv 2402.10974 (2024). Cross-dataset tests on CIC-IDS2017, CSE-CIC-IDS2018 and corrected versions.
- Verkerken et al. (2022). *Towards Model Generalization for Intrusion Detection: Unsupervised Machine Learning Techniques.* Journal of Network and Systems Management. About 25.6% average accuracy drop in inter-dataset evaluation.
- [BCCC-CSE-CIC-IDS2018](https://www.yorku.ca/research/bccc/ucs-technical/cybersecurity-datasets-cds/large-scale-intrusion-detection-dataset-bccc-cse-cic-ids2018/) (York University). An enhanced version of CSE-CIC-IDS2018 with relabelled DoS attacks.

## Next steps

- Compare 2017 and 2018 Hulk flows inside the pattern on all other features (diagnosis only), to see what the models use to tell them apart.
- Look at the 20.9% of 2018 Hulk flows outside the pattern.
- Run the variant that drops only the four features named by Engelen et al.
- Add a KS-based (Kolmogorov–Smirnov) shift analysis that compares whole distributions.
- Add SHAP analysis to see what the models rely on.
- Test on more 2018 days.
- Try corrected versions of the datasets.

## How to run

Windows PowerShell, from the project folder:

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

On Mac or Linux:

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Put the raw CSV files in `data/raw/2017/` (8 files) and `data/raw/2018/` (1 file). Then run the scripts in this order:

```powershell
python src/explore.py                    # first look at labels and columns
python src/clean.py                      # clean and align both datasets
python src/sample_split.py --seed 42     # 300,000-row sample, 70/30 split
python src/train.py --seed 42            # train and test on 2017
python src/test_2018.py                  # test on 2018 (deduplicated)
python src/test_2018_extras.py           # 2018 all flows and the broken-flow check
python src/diagnose_shift.py             # which features differ between years
python src/train_no_shortcuts.py --seed 42   # retrain without 6 features
python src/sanity_2018.py --seed 42      # sanity check: train and test inside 2018
python src/multi_seed.py --seeds 42 1 2 3 4  # repeat the main experiment with 5 seeds
python src/test_broken_hypothesis.py --seed 42   # broken-flow hypothesis, 2017 only
python src/hulk_pattern.py               # the 2018 Hulk pattern in 2017 data
python src/make_charts.py                # draw the charts from results/*.txt
```

Memory is tight on large files, so the scripts read data in chunks.

## Project log

- [DECISIONS.md](DECISIONS.md): design choices and the reasons for them
- [PROGRESS.md](PROGRESS.md): what was done at each step, with results
- [notes.md](notes.md): predictions, observations and comments

*Code written with AI assistance (Claude Code). Research design, decisions, checks and analysis are my own.*

## Progress log

- Dec 14, 2026: Explored both datasets, aligned 76 features, cleaned data. Found 22% duplicates in CIC-IDS2017 and 44% in CSE-CIC-IDS2018; DoS Slowhttptest reduced from 139,890 to 55 unique flows.
- Dec 14, 2026: Finding 1: 2017-trained models collapse on 2018 (macro-F1 0.996-0.998 to 0.43). Finding 2: 82% of 2018 DoS Hulk flows are broken, but data-carrying ones are also missed. Finding 3: removing six known shortcut features does not help.
- Dec 15, 2026: Sanity check, five seeds, broken-flow hypothesis test (partly supported), and Finding 4 (the Hulk pattern).
