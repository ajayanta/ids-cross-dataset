"""Make the README charts from the numbers in results/*.txt (no numbers typed by hand).

Reads:  results/results_2017.txt, results/results_2018.txt,
        results/results_2018_extras.txt, results/diagnose_shift.txt, results/results_no_shortcuts.txt,
        results/multi_seed.txt, results/hulk_pattern.txt
Writes: results/figures/headline.png, broken_flows.png, hulk_features.png, no_shortcuts_comparison.png,
        hulk_pattern.png

No randomness, so no --seed. Usage: python src/make_charts.py
"""
import re
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker
from matplotlib.ticker import FuncFormatter

ROOT = Path(__file__).resolve().parent.parent
RES = ROOT / "results"
OUT = RES / "figures"
OUT.mkdir(parents=True, exist_ok=True)

# Colours: validated with the dataviz palette validator (all checks pass; the contrast
# warning is handled by putting the value on every bar).
BLUE, ORANGE = "#257de0", "#f47230"            # models: Random Forest, LightGBM
VIOLET, AQUA, YELLOW = "#6a4ce2", "#00b894", "#f2a600"  # data: 2017, 2018 all, 2018 with data
INK, SOFT, GRID = "#191919", "#666666", "#e3e3e3"
plt.rcParams.update({"font.size": 15, "axes.titlesize": 19, "axes.titleweight": "bold",
                     "axes.labelsize": 16, "xtick.labelsize": 15, "ytick.labelsize": 14,
                     "text.color": INK, "axes.labelcolor": INK, "xtick.color": INK,
                     "ytick.color": SOFT, "font.family": "DejaVu Sans"})


def read(name):
    return (RES / name).read_text(encoding="utf-8")


# ---------------------------------------------------------------- read numbers
def macro_f1(text):
    """{'RandomForest': x, 'LightGBM': y} from the '===== Model' / 'macro-F1:' lines."""
    return {m: float(v) for m, v in re.findall(r"=====\s*(\w+)[^=\n]*=====\s*\nmacro-F1:\s*([\d.]+)", text)}


def always_benign_f1(n_benign, n_attack):
    """macro-F1 of a model that answers 'Benign' for every flow (computed from the counts)."""
    p = n_benign / (n_benign + n_attack)           # precision of the Benign class
    return (2 * p / (p + 1) + 0.0) / 2             # Benign F1 (recall = 1), Attack F1 = 0


t17, t18, tex = read("results_2017.txt"), read("results_2018.txt"), read("results_2018_extras.txt")
f1_17 = macro_f1(t17)
f1_18 = macro_f1(t18)
all_block = tex[tex.index("2018 ALL FLOWS"):tex.index("Broken-flow check")]
f1_all = macro_f1(all_block)
cnt = lambda s: tuple(int(x) for x in re.search(r"\((\d+) Benign, (\d+) Attack\)", s).groups())
base_18 = always_benign_f1(*cnt(t18))
base_all = always_benign_f1(*cnt(all_block))


# 5-seed summary: {(model, test set): (mean macro-F1, std)}
ms_txt = read("multi_seed.txt")
ms_txt = ms_txt[ms_txt.index("SUMMARY"):ms_txt.index("PER SEED")]
ms = {}
for m, tset, mean, std in re.findall(
        r"^(RandomForest|LightGBM)\s+(2017 test|2018 dedup|2018 all flows)\s+([\d.]+) \+/- ([\d.]+)", ms_txt, re.M):
    ms[(m, tset)] = (float(mean), float(std))
n_seeds = len(re.findall(r"^---- seed", read("multi_seed.txt"), re.M))


def broken_pct(section_title):
    """{'BENIGN': %, 'DoS Hulk': %} from one 'Broken-flow check: <title>' table."""
    start = tex.index(f"Broken-flow check: {section_title}")
    sec = tex[start:tex.index("---", start)]
    out = {}
    for label in ("BENIGN", "DoS Hulk"):
        m = re.search(rf"^{re.escape(label)}\s+\d+\s+\d+\s+\d+\s+\d+\s+([\d.]+)%", sec, re.M)
        out[label] = float(m.group(1))
    return out


br17 = broken_pct("2017 held-out test split")
br18 = broken_pct("2018 deduplicated")

med_txt = read("diagnose_shift.txt").split("Medians (2017 vs 2018)")[1]
FEATS = ["Bwd Packet Length Mean", "Bwd Packet Length Max", "Total Length of Bwd Packets"]
med = {}
for f in FEATS:
    nums = re.search(rf"^{re.escape(f)}\s+(.*)$", med_txt, re.M).group(1).split()
    v = [float(x) for x in nums]  # Benign17, Benign18, Hulk17, Hulk18(all), HulkData17, HulkData18
    med[f] = (v[2], v[3], v[5])


def style(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(SOFT)
    ax.yaxis.grid(True, color=GRID, lw=1)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)


def bar_labels(ax, bars, fmt, pad_frac=0.012):
    top = ax.get_ylim()[1]
    for b in bars:
        ax.text(b.get_x() + b.get_width() / 2, b.get_height() + top * pad_frac, fmt(b.get_height()),
                ha="center", va="bottom", fontsize=15, fontweight="bold", color=INK)


# ---------------------------------------------------------------- chart 1
# Bars = mean macro-F1 over the seeds in results/multi_seed.txt; whiskers = +/- 1 std.
fig, ax = plt.subplots(figsize=(11, 6.8))
groups = ["2017 test\n(same network)", "2018 deduplicated\n(new network)", "2018 all flows\n(new network)"]
keys = ["2017 test", "2018 dedup", "2018 all flows"]
rf = [ms[("RandomForest", k)] for k in keys]
lg = [ms[("LightGBM", k)] for k in keys]
w = 0.34
xs = range(3)
ax.set_ylim(0, 1.12)
err = dict(ecolor=INK, capsize=5, elinewidth=1.8, capthick=1.8)
b1 = ax.bar([x - w / 2 - 0.01 for x in xs], [v[0] for v in rf], w, yerr=[v[1] for v in rf],
            color=BLUE, label="Random Forest", error_kw=err)
b2 = ax.bar([x + w / 2 + 0.01 for x in xs], [v[0] for v in lg], w, yerr=[v[1] for v in lg],
            color=ORANGE, label="LightGBM", error_kw=err)
for bars, vals in ((b1, rf), (b2, lg)):
    for b, (mean, std) in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, mean + std + 0.012, f"{mean:.3f}",
                ha="center", va="bottom", fontsize=15, fontweight="bold", color=INK)
for x, base in ((1, base_18), (2, base_all)):   # "always predict Benign" reference lines
    ax.plot([x - 0.42, x + 0.42], [base, base], ls="--", lw=2, color=INK, zorder=3)
    ax.text(x, base + 0.085, f"- - -  always predict Benign: {base:.2f}", ha="center", va="bottom",
            fontsize=12.5, color=INK, zorder=4)
ax.set_xticks(list(xs), groups)
ax.set_ylabel(f"macro-F1, mean of {n_seeds} seeds (higher is better)")
ax.set_title("Detectors trained on CIC-IDS2017 fail on CSE-CIC-IDS2018", pad=18)
ax.legend(loc="upper right", frameon=False, fontsize=15, ncol=2, bbox_to_anchor=(1, 1.0))
ax.text(0.0, -0.17, "Whiskers: +/- 1 standard deviation over seeds (tiny, so barely visible).",
        transform=ax.transAxes, fontsize=11.5, color=SOFT)
style(ax)
fig.tight_layout()
fig.savefig(OUT / "headline.png", dpi=150, facecolor="white")
plt.close(fig)

# ---------------------------------------------------------------- chart 2
fig, ax = plt.subplots(figsize=(9.5, 6.5))
ax.set_ylim(0, 128)
ax.set_yticks(range(0, 101, 20))
cats = ["Benign", "DoS Hulk"]
v17 = [br17["BENIGN"], br17["DoS Hulk"]]
v18 = [br18["BENIGN"], br18["DoS Hulk"]]
w = 0.34
b1 = ax.bar([x - w / 2 - 0.01 for x in range(2)], v17, w, color=VIOLET, label="2017 (held-out test split)")
b2 = ax.bar([x + w / 2 + 0.01 for x in range(2)], v18, w, color=AQUA, label="2018 (deduplicated)")
bar_labels(ax, b1, lambda v: f"{v:.1f}%")
bar_labels(ax, b2, lambda v: f"{v:.1f}%")
ax.set_xticks(range(2), cats)
ax.set_ylabel("% of flows that are \"broken\"")
ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0f}%"))
ax.set_title("Most 2018 DoS Hulk flows are broken", pad=30)
ax.text(0.5, 1.025, "broken = zero bytes or no backward packets", transform=ax.transAxes,
        ha="center", va="bottom", fontsize=14, color=SOFT)
ax.legend(loc="upper left", frameon=False, fontsize=14, bbox_to_anchor=(0, 1.0))
style(ax)
fig.tight_layout()
fig.savefig(OUT / "broken_flows.png", dpi=150, facecolor="white")
plt.close(fig)

# ---------------------------------------------------------------- chart 3
fig, ax = plt.subplots(figsize=(12, 7))
ax.set_yscale("symlog", linthresh=10)            # log scale that can show 0 at the baseline
ax.set_ylim(0, 4e5)
series = [("2017 Hulk", VIOLET), ("2018 Hulk (all)", AQUA), ("2018 Hulk with data", YELLOW)]
w = 0.26
for k, (name, col) in enumerate(series):
    vals = [med[f][k] for f in FEATS]
    bars = ax.bar([i + (k - 1) * (w + 0.015) for i in range(3)], vals, w, color=col, label=name)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, max(v, 1) * 1.15 if v else 1.6,
                f"{v:,.0f}", ha="center", va="bottom", fontsize=15, fontweight="bold", color=INK)
ax.set_xticks(range(3), [f.replace("Length of ", "Length\nof ").replace("Packet Length ", "Packet\nLength ")
                         for f in FEATS])
ax.set_yticks([0, 10, 100, 1000, 10000])
ax.yaxis.set_minor_locator(matplotlib.ticker.NullLocator())
ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:,.0f}"))
ax.set_ylabel("median value (log scale; 0 sits on the baseline)")
ax.set_title("2017 Hulk gets big server replies; 2018 Hulk mostly gets none", pad=18)
ax.legend(loc="upper center", frameon=False, fontsize=14, ncol=3)
style(ax)
fig.tight_layout()
fig.savefig(OUT / "hulk_features.png", dpi=150, facecolor="white")
plt.close(fig)


# ---------------------------------------------------------------- chart 4
from matplotlib.lines import Line2D

ns = read("results_no_shortcuts.txt")
new = {}
for title, sec in re.findall(r"######## ([^:]+):.*?\n(.*?)(?=\n######## |\Z)", ns, re.S):
    new[title] = macro_f1(sec)
sets = ["2017 test", "2018 deduplicated", "2018 all flows"]
old = {"2017 test": f1_17, "2018 deduplicated": f1_18, "2018 all flows": f1_all}
base = {"2018 deduplicated": base_18, "2018 all flows": base_all}
MAG, GRN = "#ee7fac", "#008a17"   # validated pair (adjacent slots 5 and 6); values are on every bar
fig, axes = plt.subplots(1, 2, figsize=(13.5, 5.6), sharey=True)
labels = ["2017 test\n(same network)", "2018\ndeduplicated", "2018\nall flows"]
w = 0.36
for ax, model in zip(axes, ("RandomForest", "LightGBM")):
    a = [old[s][model] for s in sets]
    b = [new[s][model] for s in sets]
    ax.set_ylim(0, 1.1)
    b1 = ax.bar([i - w / 2 - 0.01 for i in range(3)], a, w, color=MAG)
    b2 = ax.bar([i + w / 2 + 0.01 for i in range(3)], b, w, color=GRN)
    for bars in (b1, b2):
        for r in bars:
            ax.text(r.get_x() + r.get_width() / 2, r.get_height() + 0.012, f"{r.get_height():.3f}",
                    ha="center", va="bottom", fontsize=13, fontweight="bold")
    for i, s_ in enumerate(sets):
        if s_ in base:
            ax.plot([i - 0.44, i + 0.44], [base[s_]] * 2, ls="--", lw=2, color=INK, zorder=3)
    ax.set_xticks(range(3), labels)
    ax.set_title(model.replace("RandomForest", "Random Forest"), fontsize=17, pad=8)
    style(ax)
axes[0].set_ylabel("macro-F1 (higher is better)")
handles = [plt.Rectangle((0, 0), 1, 1, color=MAG), plt.Rectangle((0, 0), 1, 1, color=GRN),
           Line2D([0], [0], color=INK, ls="--", lw=2)]
fig.suptitle("Removing the 6 shortcut features changes almost nothing", fontsize=19,
             fontweight="bold", y=0.985)
fig.legend(handles, ["All 76 features", "Without 6 shortcut features", "always predict Benign"],
           loc="upper center", ncol=3, frameon=False, fontsize=14, bbox_to_anchor=(0.5, 0.935))
fig.tight_layout(rect=(0, 0, 1, 0.89))
fig.savefig(OUT / "no_shortcuts_comparison.png", dpi=150, facecolor="white")
plt.close(fig)

# ---------------------------------------------------------------- chart 5 (Hulk pattern)
hp = read("hulk_pattern.txt")
sec1 = hp[hp.index("1. 2017 TRAINING"):hp.index("2. 2018 DoS Hulk")]
rows = {}
for lab, n in re.findall(r"^(\S.*?)\s{2,}(\d+)\s+[\d.]+%\s+\d+\s+[\d.]+%\s*$", sec1, re.M):
    rows[lab.strip()] = int(n)
total = rows.pop("ALL")
mix = [("Benign", rows["BENIGN"]), ("DoS Hulk", rows["DoS Hulk"])]
mix.append(("Other attacks", total - rows["BENIGN"] - rows["DoS Hulk"]))
m_hulk = re.search(r"(\d+) of (\d+) \(([\d.]+)%\)", hp)
n_match, n_hulk = int(m_hulk.group(1)), int(m_hulk.group(2))
pred_benign = [float(x) for x in re.findall(r"matching 2018 Hulk flows: ([\d.]+)% predicted Benign", hp)]
assert len(pred_benign) == 2   # Random Forest first, then LightGBM

fig, (axa, axb) = plt.subplots(1, 2, figsize=(14, 6.4), gridspec_kw={"width_ratios": [1, 1.15]})
cols = [GRN, VIOLET, YELLOW]
vals = [100 * n / total for _, n in mix]
bars = axa.bar([m[0] for m in mix], vals, color=cols, width=0.6)
axa.set_ylim(0, 118)
for b, v, (_, n) in zip(bars, vals, mix):
    axa.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.1f}%\n({n:,})", ha="center", va="bottom",
             fontsize=14, fontweight="bold")
axa.set_ylabel("% of matching flows")
axa.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0f}%"))
axa.set_title(f"(a) 2017 training flows that\nmatch the pattern (n={total:,})", fontsize=16, pad=10)
style(axa)

bl = ["2018 Hulk flows\nmatching the pattern", "of those, predicted\nBenign: Random Forest",
      "of those, predicted\nBenign: LightGBM"]
bv = [100 * n_match / n_hulk, pred_benign[0], pred_benign[1]]
bars = axb.bar(bl, bv, color=[AQUA, BLUE, ORANGE], width=0.6)
axb.set_ylim(0, 118)
for b, v in zip(bars, bv):
    axb.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.1f}%" if b is bars[0] else f"{v:.2f}%",
             ha="center", va="bottom", fontsize=14, fontweight="bold")
axb.text(0, bv[0] / 2, f"{n_match:,}\nof {n_hulk:,}", ha="center", va="center", fontsize=13, color="white",
         fontweight="bold")
axb.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:.0f}%"))
axb.set_title("(b) 2018 Hulk flows and the models' answers", fontsize=16, pad=10)
axb.tick_params(axis="x", labelsize=12.5)
style(axb)
fig.suptitle("79% of 2018 Hulk looks like very common 2017 Benign traffic".replace("79%", f"{bv[0]:.0f}%"),
             fontsize=19, fontweight="bold", y=0.99)
fig.text(0.5, 0.005, "Pattern: 0 backward packets, at most 3 forward packets, duration under 0.1 s. "
         "Read from 2018 medians, so it explains the failure but is not a generalisation test.",
         ha="center", fontsize=11.5, color=SOFT)
fig.tight_layout(rect=(0, 0.03, 1, 0.95))
fig.savefig(OUT / "hulk_pattern.png", dpi=150, facecolor="white")
plt.close(fig)

print("Numbers read from results files:")
print(" macro-F1 2017:", f1_17, " 2018 dedup:", f1_18, " 2018 all:", f1_all)
print(f" always-Benign baselines: dedup {base_18:.4f}, all flows {base_all:.4f}")
print(" broken % 2017:", br17, " 2018:", br18)
print(" medians (2017 Hulk, 2018 Hulk all, 2018 Hulk with data):", med)
print(" no-shortcut macro-F1:", new)
print(" multi-seed summary:", ms)
print(" hulk pattern:", mix, n_match, n_hulk, pred_benign)
print("Saved:", *sorted(p.name for p in OUT.glob("*.png")))
