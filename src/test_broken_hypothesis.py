"""Step 4: test the broken-flow hypothesis using 2017 data ONLY (2018 is never read).

Hypothesis: in 2017, broken flows (zero total bytes OR no backward packets) are mostly Benign,
so the models may have learned "broken-looking = normal".

Reports on the 2017 test split (seed-42 split, saved seed-42 models):
  1. share of broken flows per label
  2. % predicted Attack, broken vs data-carrying, per label, for Random Forest and LightGBM
  3. mean predicted Attack probability, broken vs data-carrying, per label
  4. depth-3 decision tree on the 2017 training data: rules + macro-F1 on the 2017 test split
  5. verdict against success criteria fixed before running (see DECISIONS.md)

Usage: python src/test_broken_hypothesis.py --seed 42
The seed only affects the decision tree (tie-breaking). The split and models are the saved seed-42 ones.
"""
import argparse
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score
from sklearn.tree import DecisionTreeClassifier, export_text

p = argparse.ArgumentParser()
p.add_argument("--seed", type=int, default=42)
args = p.parse_args()

ROOT = Path(__file__).resolve().parent.parent
PROC = ROOT / "data" / "processed"
train = pd.read_parquet(PROC / "train_2017.parquet")
test = pd.read_parquet(PROC / "test_2017.parquet")
FEATURES = [c for c in train.columns if c not in ("Label", "Binary")]
assert len(FEATURES) == 76
X_tr, y_tr = train[FEATURES], (train["Binary"] == "Attack").astype(int)
X_te, y_te = test[FEATURES], (test["Binary"] == "Attack").astype(int)

# broken = zero total bytes OR no backward packets (definition in DECISIONS.md)
test = test.assign(broken=(((test["Total Length of Fwd Packets"] + test["Total Length of Bwd Packets"]) == 0)
                           | (test["Total Backward Packets"] == 0)).to_numpy())
GAP_PP = 5.0  # criterion (a): broken attacks must be detected more than 5 percentage points worse
NO_REPLY = ["Total Backward Packets", "Total Length of Bwd Packets", "Bwd Packet Length Max",
            "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
            "Avg Bwd Segment Size", "Subflow Bwd Packets", "Subflow Bwd Bytes", "Bwd Packets/s"]

lines = [f"Broken-flow hypothesis test, 2017 data only. seed={args.seed}. Test split: {len(test)} rows "
         f"({int(test.broken.sum())} broken).",
         "broken = zero total bytes OR no backward packets; carries data = neither.", ""]

# ---- 1. share of broken flows per label
lines += ["1. Share of broken flows per label (2017 test split)",
          f"{'Label':<30}{'rows':>8}{'broken':>8}{'broken %':>10}"]
for label, g in test.groupby("Label"):
    lines.append(f"{label:<30}{len(g):>8}{int(g.broken.sum()):>8}{100 * g.broken.mean():>9.1f}%")
nb, na = test[test.Label == "BENIGN"], test[test.Label != "BENIGN"]
lines += [f"{'ALL Benign':<30}{len(nb):>8}{int(nb.broken.sum()):>8}{100 * nb.broken.mean():>9.1f}%",
          f"{'ALL attacks':<30}{len(na):>8}{int(na.broken.sum()):>8}{100 * na.broken.mean():>9.1f}%",
          f"Of all broken flows, {100 * (test[test.broken].Label == 'BENIGN').mean():.1f}% are Benign "
          f"({int(test.broken.sum())} broken flows in total).", ""]

# ---- 2 and 3. model predictions
preds, probs = {}, {}
for name in ("RandomForest", "LightGBM"):
    m = joblib.load(ROOT / "models" / f"{name}.joblib")
    preds[name] = m.predict(X_te)
    probs[name] = m.predict_proba(X_te)[:, 1]


def fmt(vals, pct):
    if len(vals) == 0:
        return "n/a (0)"
    return (f"{100 * vals.mean():.2f}% " if pct else f"{vals.mean():.4f} ") + f"({len(vals)})"


lines += ["2. % predicted Attack, broken vs carries data (saved seed-42 models)"]
gaps = {}
for name in preds:
    t = test.assign(pred=preds[name], prob=probs[name])
    lines += [f"--- {name} ---", f"{'Label':<30}{'broken (n)':>22}{'carries data (n)':>24}"]
    for label, g in t.groupby("Label"):
        tag = label + (" [false alarm]" if label == "BENIGN" else "")
        lines.append(f"{tag:<30}{fmt(g[g.broken].pred, True):>22}{fmt(g[~g.broken].pred, True):>24}")
    att = t[t.Label != "BENIGN"]
    rb, rd = 100 * att[att.broken].pred.mean(), 100 * att[~att.broken].pred.mean()
    gaps[name] = rd - rb
    lines += [f"{'ALL ATTACKS (recall)':<30}{fmt(att[att.broken].pred, True):>22}{fmt(att[~att.broken].pred, True):>24}",
              f"  gap in recall (carries data minus broken): {rd - rb:+.2f} percentage points", ""]

lines += ["3. Mean predicted Attack probability, broken vs carries data (1.0 = sure it is an attack)"]
for name in preds:
    t = test.assign(prob=probs[name])
    lines += [f"--- {name} ---", f"{'Label':<30}{'broken (n)':>22}{'carries data (n)':>24}"]
    for label, g in t.groupby("Label"):
        lines.append(f"{label:<30}{fmt(g[g.broken].prob, False):>22}{fmt(g[~g.broken].prob, False):>24}")
    lines.append("")

# ---- 4. depth-3 decision tree
tree = DecisionTreeClassifier(max_depth=3, random_state=args.seed).fit(X_tr, y_tr)
tpred = tree.predict(X_te)
lines += ["4. Decision tree, max depth 3, trained on 2017 train split (class 0 = Benign, 1 = Attack)",
          f"macro-F1 on 2017 test split: {f1_score(y_te, tpred, average='macro'):.4f}", "",
          export_text(tree, feature_names=FEATURES, show_weights=True), ""]

# Criterion (b): is there a Benign leaf whose path contains a "no reply" feature on its LOW side (<=)?
t_ = tree.tree_
benign_no_reply_paths = []


def walk(node, path):
    if t_.children_left[node] == -1:
        if int(np.argmax(t_.value[node][0])) == 0 and any(f in NO_REPLY and op == "<=" for f, op, _ in path):
            benign_no_reply_paths.append(" AND ".join(f"{f} {op} {thr:.2f}" for f, op, thr in path))
        return
    f, thr = FEATURES[t_.feature[node]], t_.threshold[node]
    walk(t_.children_left[node], path + [(f, "<=", thr)])
    walk(t_.children_right[node], path + [(f, ">", thr)])


walk(0, [])
used = sorted({FEATURES[i] for i in t_.feature if i >= 0})
lines += [f"Features used by the tree: {', '.join(used)}",
          f"'No reply' features checked: {', '.join(NO_REPLY)}",
          f"Benign leaves reached through a LOW 'no reply' value: {len(benign_no_reply_paths)}"]
lines += [f"  - {s}" for s in benign_no_reply_paths] + [""]

# ---- 5. verdict
a = all(g > GAP_PP for g in gaps.values())
b = len(benign_no_reply_paths) > 0
lines += ["5. Verdict against the criteria fixed before running",
          f"(a) broken attacks detected more than {GAP_PP:.0f} pp worse than data-carrying attacks, for BOTH models: "
          + ", ".join(f"{n} gap {g:+.2f} pp" for n, g in gaps.items()) + f"  -> {'MET' if a else 'NOT MET'}",
          f"(b) depth-3 tree sends flows to Benign via a low 'no reply' feature: "
          f"{len(benign_no_reply_paths)} such Benign leaf/leaves  -> {'MET' if b else 'NOT MET'}"]
verdict = "SUPPORTED" if a and b else ("PARTLY SUPPORTED" if a or b else "NOT SUPPORTED")
lines += [f"VERDICT: {verdict}", "",
          "Caveats: 2017 only, so this tests what the models learned, not what happens on 2018. "
          "'Broken attacks' are mostly large classes; small attack types have few broken rows (see section 2 counts)."]

(ROOT / "results").mkdir(exist_ok=True)
(ROOT / "results" / "broken_hypothesis.txt").write_text("\n".join(lines), encoding="utf-8")
print("\n".join(lines))
