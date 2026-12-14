# Decisions

## 2026-12-14: Binary classification for the main experiment
- **Decision:** Use binary classification (Benign vs Attack) for the main experiment.
- **Reason:** The 2018 test file contains only 2 attack types, and the main question is whether attacks are still detected on a new network.
- **Follow-up:** Report per-attack-type detection rates for 2018. Multi-class can be added later.

## 2026-12-14: Drop Destination Port from both datasets
- **Decision:** Drop Destination Port / Dst Port from both datasets.
- **Reason:** Many attacks hit specific ports, so a model could learn "port 80 = attack" instead of learning how traffic behaves. That shortcut might not hold on a new network.

## 2026-12-14 (pending): 2018 test set, deduplicated vs all flows
- **Plan:** For the 2018 test set, report results on both deduplicated data (main) and all flows (extra). Test-set duplicates don't cause leakage, but they change class weighting.
- **Status:** To confirm next session after inspecting Slowhttptest rows.
