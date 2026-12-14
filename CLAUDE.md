# Project: "Does an intrusion detector survive a new network?"

We train ML intrusion detection models on CIC-IDS2017 and test them, unchanged, on CSE-CIC-IDS2018 to measure how much performance drops on a new network.

## Folders
- `data/raw/2017/` has the 8 CIC-IDS2017 MachineLearningCSV files
- `data/raw/2018/` has `Friday-16-02-2018_TrafficForML_CICFlowMeter.csv`
- `src/` for code
- `results/` for outputs

## Rules
- 2018 data is for testing only, never for training or tuning.
- Fit any cleaning, scaling or feature selection on 2017 training data only.
- Always report macro-F1 and per-class precision, recall and F1, not just accuracy.
- Files are large: read only needed columns, and use samples (about 300,000 rows) for training.
- Every script that uses randomness takes a `--seed` argument.
- Never hand-edit numbers in `results/`.
- I am a beginner learning cybersecurity and ML. Explain what you do in simple words, and explain new concepts when they come up.
- Ask me before making big design decisions.

## Research habits
- Keep `PROGRESS.md` updated: what was done, decisions, results, next step.
- When I make a design choice, remind me to log it in `DECISIONS.md` with the reason.
- Before running an experiment, ask me for my prediction of the result.
