#!/usr/bin/env python3
"""Generate all RuleForge figures from pipeline artifacts.

Reads artifacts/scores.json and artifacts/coverage.json (produced by
run_pipeline.py) and renders:

  1. detection_scoreboard.png   coverage vs FP, colored by rule source
  2. attack_coverage_heatmap.png ATT&CK technique x metric heatmap
  3. evasion_resistance.png       per-rule fraction of mutations defeated
  4. fp_vs_noise.png              FP rate vs benign-noise volume (robustness)

Run:  python figures/make_figures.py --artifacts artifacts --out figures

Author: Krishita Sanjay Choksi
"""

from __future__ import annotations

import argparse
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402


SOURCE_COLOR = {
    "handwritten": "#2563eb",
    "ml-drafted": "#16a34a",
    "ml-hardened": "#7c3aed",
    "public": "#dc2626",
}
SOURCE_MARKER = {
    "handwritten": "o", "ml-drafted": "s", "ml-hardened": "D", "public": "^",
}


def _load(artifacts):
    with open(os.path.join(artifacts, "scores.json")) as fh:
        scores = json.load(fh)
    with open(os.path.join(artifacts, "coverage.json")) as fh:
        coverage = json.load(fh)
    return scores, coverage


def fig_scoreboard(scores, out):
    fig, ax = plt.subplots(figsize=(8, 6))
    seen = set()
    for s in scores:
        src = s["source"]
        ax.scatter(
            s["fp_rate"], s["coverage"],
            s=140, alpha=0.8,
            c=SOURCE_COLOR.get(src, "#666"),
            marker=SOURCE_MARKER.get(src, "o"),
            edgecolors="white", linewidths=1.2,
            label=src if src not in seen else None,
        )
        seen.add(src)
    ax.set_xlabel("False-positive rate  (lower is better) →", fontsize=11)
    ax.set_ylabel("Coverage / true-positive rate  (higher is better) →", fontsize=11)
    ax.set_title("RuleForge Detection Scoreboard\ncoverage vs false-positive rate by rule source",
                 fontsize=12, fontweight="bold")
    ax.axvspan(-0.005, 0.02, color="#16a34a", alpha=0.06)
    ax.text(0.005, 0.05, "usable\nzone", color="#16a34a", fontsize=9)
    ax.set_ylim(-0.05, 1.08)
    ax.grid(True, alpha=0.25)
    ax.legend(title="rule source", loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "detection_scoreboard.png"), dpi=150)
    plt.close(fig)


def fig_heatmap(coverage, out):
    metrics = ["coverage", "evasion_res"]
    inv = ["fp_rate"]
    labels = [c["attack_id"] for c in coverage]
    cols = ["coverage", "evasion_res", "1 - fp_rate"]
    data = []
    for c in coverage:
        data.append([c["coverage"], c["evasion_res"], 1.0 - c["fp_rate"]])

    fig, ax = plt.subplots(figsize=(6, 0.6 * len(coverage) + 1.5))
    im = ax.imshow(data, cmap="RdYlGn", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(cols)))
    ax.set_xticklabels(cols, rotation=20, ha="right")
    ax.set_yticks(range(len(labels)))
    ax.set_yticklabels([f"{c['attack_id']}  {c['name'][:22]}" for c in coverage], fontsize=8)
    for i in range(len(coverage)):
        for j in range(len(cols)):
            ax.text(j, i, f"{data[i][j]:.2f}", ha="center", va="center", fontsize=8)
    ax.set_title("ATT&CK Coverage Heatmap\n(green = good; best rule per technique)",
                 fontsize=11, fontweight="bold")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="score (0–1)")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "attack_coverage_heatmap.png"), dpi=150)
    plt.close(fig)


def fig_evasion(scores, out):
    muts = sorted({m for s in scores for m in s.get("per_mutation", {})})
    rules = [s for s in scores if s.get("per_mutation")]
    if not rules or not muts:
        return
    fig, ax = plt.subplots(figsize=(9, 0.42 * len(rules) + 2))
    y = range(len(rules))
    # defeated fraction = 1 - caught
    import numpy as np
    left = np.zeros(len(rules))
    cmap = plt.get_cmap("tab10")
    for k, m in enumerate(muts):
        vals = [1.0 - rules[i]["per_mutation"].get(m, 0.0) for i in range(len(rules))]
        ax.barh(list(y), vals, left=left, color=cmap(k % 10), label=m, height=0.7)
        left = left + np.array(vals)
    ax.set_yticks(list(y))
    ax.set_yticklabels([f"{r['rule_title'][:34]} [{r['source'][:4]}]" for r in rules], fontsize=8)
    ax.set_xlabel("Σ (fraction of variants defeated) across mutation types  →  (lower is better)")
    ax.set_title("Evasion Resistance — which mutation types defeat each rule",
                 fontsize=11, fontweight="bold")
    ax.legend(ncol=3, fontsize=8, loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "evasion_resistance.png"), dpi=150)
    plt.close(fig)


def fig_fp_vs_noise(out):
    """Re-run the pipeline at several benign volumes to show FP robustness."""
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from ruleforge.baselines import public_baselines
    from ruleforge.scoring import score_ruleset
    from ruleforge.sigma import load_rules_from_dir
    from ruleforge.telemetry_generator import GenConfig, generate
    import numpy as np

    volumes = [500, 1000, 2000, 4000, 8000]
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    hand = load_rules_from_dir(os.path.join(root, "rules/sigma"), source="handwritten")
    pub = public_baselines()

    series = {"handwritten (mean)": [], "public (mean)": []}
    for v in volumes:
        ds = generate(GenConfig(seed=1710, benign_events=v, attack_repeats=20))
        sc = score_ruleset(hand + pub, ds.attack, ds.benign, run_evasion=False)
        hand_fp = np.mean([s.fp_rate for s in sc if s.source == "handwritten"])
        pub_fp = np.mean([s.fp_rate for s in sc if s.source == "public"])
        series["handwritten (mean)"].append(hand_fp)
        series["public (mean)"].append(pub_fp)

    fig, ax = plt.subplots(figsize=(8, 5))
    ax.plot(volumes, series["handwritten (mean)"], "o-", color="#2563eb", label="hand-written (mean)")
    ax.plot(volumes, series["public (mean)"], "^-", color="#dc2626", label="public (mean)")
    ax.set_xlabel("Benign-noise volume (events)")
    ax.set_ylabel("Mean false-positive rate")
    ax.set_title("False-Positive Rate vs Benign-Noise Volume\n(precise rules stay flat; naive rules stay noisy)",
                 fontsize=11, fontweight="bold")
    ax.grid(True, alpha=0.25)
    ax.legend()
    fig.tight_layout()
    fig.savefig(os.path.join(out, "fp_vs_noise.png"), dpi=150)
    plt.close(fig)


def fig_hardening_gains(scores, out):
    """Evasion resistance before vs after auto-hardening, per technique."""
    import numpy as np
    base = {s["attack_id"]: s for s in scores if s["source"] == "ml-drafted"}
    hard = {s["attack_id"]: s for s in scores if s["source"] == "ml-hardened"}
    tids = sorted(set(base) & set(hard))
    if not tids:
        return
    b = [base[t]["evasion_res"] for t in tids]
    h = [hard[t]["evasion_res"] for t in tids]
    y = np.arange(len(tids))
    fig, ax = plt.subplots(figsize=(8, 0.6 * len(tids) + 2))
    ax.barh(y - 0.2, b, height=0.38, color="#16a34a", label="ml-drafted (baseline)")
    ax.barh(y + 0.2, h, height=0.38, color="#7c3aed", label="ml-hardened")
    for i, t in enumerate(tids):
        if hard[t]["evasion_res"] > base[t]["evasion_res"] + 1e-9:
            ax.annotate("↑ hardened", (max(b[i], h[i]) + 0.02, i),
                        va="center", fontsize=8, color="#7c3aed")
    ax.set_yticks(y)
    ax.set_yticklabels(tids)
    ax.set_xlabel("Evasion resistance (fraction of mutations still caught) →")
    ax.set_xlim(0, 1.25)
    ax.set_title("Evasion-Aware Auto-Hardening\nmutation-invariant redraft vs baseline ML draft",
                 fontsize=11, fontweight="bold")
    ax.legend(loc="lower right")
    fig.tight_layout()
    fig.savefig(os.path.join(out, "hardening_gains.png"), dpi=150)
    plt.close(fig)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts", default="artifacts")
    ap.add_argument("--out", default="figures")
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    scores, coverage = _load(args.artifacts)

    fig_scoreboard(scores, args.out)
    fig_heatmap(coverage, args.out)
    fig_evasion(scores, args.out)
    fig_fp_vs_noise(args.out)
    fig_hardening_gains(scores, args.out)
    print(f"Figures written to {args.out}/:")
    for f in ("detection_scoreboard.png", "attack_coverage_heatmap.png",
              "evasion_resistance.png", "fp_vs_noise.png", "hardening_gains.png"):
        print(f"  - {os.path.join(args.out, f)}")


if __name__ == "__main__":
    main()
