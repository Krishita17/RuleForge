#!/usr/bin/env python3
"""RuleForge Tier-1 end-to-end pipeline.

    generate telemetry -> diff attack vs benign -> ML-draft candidate rules
    -> score every rule (hand-written / ML-drafted / public) for coverage,
    false-positive rate and evasion robustness -> write report + JSON artifacts.

Run:  python run_pipeline.py --out artifacts
Then: python figures/make_figures.py --artifacts artifacts

Author: Krishita Sanjay Choksi
"""

from __future__ import annotations

import argparse
import os

from ruleforge.attacks import build_library
from ruleforge.baselines import public_baselines
from ruleforge.harden import draft_hardened_sigma
from ruleforge.navigator import write_layer
from ruleforge.rule_drafter import draft_sigma, draft_yara, sigma_to_yaml
from ruleforge.report import (
    coverage_to_json,
    scores_to_json,
    write_markdown_report,
)
from ruleforge.attack_matrix import build_coverage
from ruleforge.scoring import score_ruleset
from ruleforge.schema import events_to_jsonl
from ruleforge.sigma import load_rules_from_dir
from ruleforge.telemetry_generator import GenConfig, generate
from ruleforge.yara_lite import default_yara_rules


def main() -> None:
    ap = argparse.ArgumentParser(description="RuleForge Tier-1 pipeline")
    ap.add_argument("--out", default="artifacts", help="output directory")
    ap.add_argument("--seed", type=int, default=1710)
    ap.add_argument("--benign", type=int, default=4000, help="benign event volume")
    ap.add_argument("--repeats", type=int, default=25, help="repeats per technique")
    ap.add_argument("--rules-dir", default="rules/sigma")
    ap.add_argument("--no-evasion", action="store_true", help="skip evasion scoring")
    ap.add_argument("--save-drafts", action="store_true",
                    help="write ML-drafted rules to rules/sigma/ml_drafted/")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)

    # 1) Telemetry ---------------------------------------------------------- #
    print("[1/5] Generating synthetic telemetry ...")
    cfg = GenConfig(seed=args.seed, benign_events=args.benign, attack_repeats=args.repeats)
    ds = generate(cfg)
    summary = ds.summary()
    print(f"      {summary['total']} events "
          f"({summary['attack']} attack / {summary['benign']} benign)")
    events_to_jsonl(ds.events, os.path.join(args.out, "telemetry.jsonl"))

    # 2) Load hand-written + public rules ----------------------------------- #
    print("[2/5] Loading hand-written, public and YARA rules ...")
    hand_rules = load_rules_from_dir(args.rules_dir, source="handwritten")
    pub_rules = public_baselines()
    yara_rules = default_yara_rules()
    print(f"      {len(hand_rules)} hand-written, {len(pub_rules)} public, "
          f"{len(yara_rules)} YARA-lite")

    # 3) ML-assisted drafting ---------------------------------------------- #
    print("[3/5] ML-drafting + evasion-hardening candidate rules ...")
    ml_rules = []
    ml_hard = []
    ml_yara = []
    import random as _random
    hrng = _random.Random(args.seed)
    for tech in build_library():
        atk = ds.by_technique(tech.attack_id)
        if not atk:
            continue
        if tech.rule_type == "sigma":
            r = draft_sigma(tech.attack_id, atk, ds.benign)
            if r:
                ml_rules.append(r)
            h = draft_hardened_sigma(tech.attack_id, atk, ds.benign, rng=hrng)
            if h:
                ml_hard.append(h)
        else:
            y = draft_yara(tech.attack_id, atk, ds.benign)
            if y:
                ml_yara.append(y)
    print(f"      drafted {len(ml_rules)} Sigma + {len(ml_hard)} hardened + "
          f"{len(ml_yara)} YARA candidates")

    if args.save_drafts and ml_rules:
        draft_dir = os.path.join(args.rules_dir, "ml_drafted")
        os.makedirs(draft_dir, exist_ok=True)
        for r in ml_rules:
            fp = os.path.join(draft_dir, f"{r.id}.yml")
            with open(fp, "w", encoding="utf-8") as fh:
                fh.write(sigma_to_yaml(r))
        print(f"      saved drafts to {draft_dir}/")

    # 4) Score everything --------------------------------------------------- #
    print("[4/5] Scoring rules (coverage / FP / evasion) ...")
    all_rules = hand_rules + pub_rules + ml_rules + ml_hard + yara_rules + ml_yara
    scores = score_ruleset(
        all_rules, ds.attack, ds.benign, seed=args.seed,
        run_evasion=not args.no_evasion,
    )

    # 5) Report ------------------------------------------------------------- #
    print("[5/5] Writing report + JSON artifacts ...")
    coverage = build_coverage(scores)
    scores_to_json(scores, os.path.join(args.out, "scores.json"))
    coverage_to_json(coverage, os.path.join(args.out, "coverage.json"))
    write_layer(coverage, os.path.join(args.out, "attack_navigator_layer.json"))
    write_markdown_report(
        scores, os.path.join(args.out, "detection_report.md"), dataset_summary=summary
    )

    # Evasion-hardening gain: baseline ML draft vs hardened, per technique.
    base_by_t = {s.attack_id: s for s in scores if s.source == "ml-drafted"}
    hard_by_t = {s.attack_id: s for s in scores if s.source == "ml-hardened"}
    if base_by_t and hard_by_t:
        print("\n=== Evasion-hardening gains (ml-drafted -> ml-hardened) ===")
        for tid in sorted(set(base_by_t) & set(hard_by_t)):
            b, h = base_by_t[tid], hard_by_t[tid]
            arrow = "↑" if h.evasion_res > b.evasion_res else ("=" if h.evasion_res == b.evasion_res else "↓")
            print(f"  {tid:10s} evasion {b.evasion_res:.2f} -> {h.evasion_res:.2f} {arrow}"
                  f"   (fp {b.fp_rate:.3f} -> {h.fp_rate:.3f}, cov {b.coverage:.2f} -> {h.coverage:.2f})")

    # Console scoreboard
    print("\n=== Detection Scoreboard (top by quality) ===")
    print(f"{'rule':46s} {'src':11s} {'cov':>5s} {'fp':>6s} {'eva':>5s} {'qual':>6s}")
    for s in sorted(scores, key=lambda r: r.quality, reverse=True):
        print(f"{s.rule_title[:45]:46s} {s.source:11s} "
              f"{s.coverage:5.2f} {s.fp_rate:6.3f} {s.evasion_res:5.2f} {s.quality:6.3f}")
    print(f"\nArtifacts written to: {args.out}/")
    print(f"Report: {os.path.join(args.out, 'detection_report.md')}")


if __name__ == "__main__":
    main()
