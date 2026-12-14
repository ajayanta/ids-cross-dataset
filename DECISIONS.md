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
