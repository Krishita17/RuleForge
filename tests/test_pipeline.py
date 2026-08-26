"""Smoke + behavior tests for the RuleForge pipeline.

Run with:  python -m pytest -q     (or)     python tests/test_pipeline.py
No third-party test deps required beyond pytest (optional).
"""

from __future__ import annotations

import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ruleforge.baselines import public_baselines
from ruleforge.diff_engine import rank_predicates
from ruleforge.mutator import MUTATIONS, mutate_events
from ruleforge.rule_drafter import draft_sigma
from ruleforge.scoring import score_ruleset
from ruleforge.sigma import SigmaRule, load_rules_from_dir
from ruleforge.telemetry_generator import GenConfig, generate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _dataset(benign=800, repeats=10):
    return generate(GenConfig(seed=7, benign_events=benign, attack_repeats=repeats))


def test_generator_labels_and_techniques():
    ds = _dataset()
    assert ds.attack, "expected some attack events"
    assert ds.benign, "expected some benign events"
    # every attack event carries a technique id, benign carries none
    assert all(e.technique for e in ds.attack)
    assert all(e.technique is None for e in ds.benign)


def test_sigma_matcher_basic():
    rule = SigmaRule.from_dict({
        "title": "t", "id": "t",
        "detection": {
            "sel": {"process.command_line|contains": "-enc"},
            "condition": "sel",
        },
    })
    hit = {"process.command_line": "powershell.exe -enc AAAA"}
    miss = {"process.command_line": "powershell.exe -Command Get-Process"}
    assert rule.matches(hit)
    assert not rule.matches(miss)


def test_sigma_condition_and_not():
    rule = SigmaRule.from_dict({
        "title": "t", "id": "t",
        "detection": {
            "sel": {"process.name|endswith": "whoami.exe"},
            "filter": {"process.parent_name|endswith": "explorer.exe"},
            "condition": "sel and not filter",
        },
    })
    atk = {"process.name": "whoami.exe", "process.parent_name": "cmd.exe"}
    ben = {"process.name": "whoami.exe", "process.parent_name": "explorer.exe"}
    assert rule.matches(atk)
    assert not rule.matches(ben)


def test_diff_engine_finds_discriminators():
    ds = _dataset()
    atk = ds.by_technique("T1059.001")
    ranked = rank_predicates(atk, ds.benign, top_k=10)
    preds = [r.predicate for r in ranked]
    # the encoded-command flag should surface as discriminating
    assert any("-enc" in p or "enc" in p.lower() for p in preds)


def test_ml_draft_beats_or_matches_public_on_fp():
    ds = _dataset(benign=1500, repeats=15)
    ml = draft_sigma("T1082", ds.by_technique("T1082"), ds.benign)
    assert ml is not None
    pub = [r for r in public_baselines() if r.attack_id == "T1082"][0]
    sc = score_ruleset([ml, pub], ds.attack, ds.benign, run_evasion=False)
    ml_score = [s for s in sc if s.source == "ml-drafted"][0]
    pub_score = [s for s in sc if s.source == "public"][0]
    # ML draft should not be worse than the naive public rule on false positives
    assert ml_score.fp_rate <= pub_score.fp_rate + 1e-9
    assert ml_score.coverage >= 0.9


def test_handwritten_rules_load_and_score():
    ds = _dataset()
    rules = load_rules_from_dir(os.path.join(ROOT, "rules/sigma"), source="handwritten")
    assert rules, "no hand-written rules loaded"
    scores = score_ruleset(rules, ds.attack, ds.benign, run_evasion=True)
    # every hand-written rule should have high coverage and low FP
    for s in scores:
        assert s.coverage >= 0.9, f"{s.rule_title} coverage {s.coverage}"
        assert s.fp_rate <= 0.02, f"{s.rule_title} fp {s.fp_rate}"


def test_mutator_produces_all_types():
    ds = _dataset()
    atk = ds.by_technique("T1059.001")[:3]
    variants = mutate_events(atk, random.Random(0))
    types = {mt for mt, _ in variants}
    assert types == set(MUTATIONS.keys())


def test_flatten_gates_fields_by_event_type():
    """Numeric network fields must be absent on non-network events, so a
    predicate like network.bytes_sent|lte:300 cannot match a process event."""
    ds = _dataset()
    proc = next(e for e in ds.attack if e.event_type == "process_creation")
    net = next(e for e in ds.attack if e.event_type == "network_connection")
    assert "network.bytes_sent" not in proc.flatten()
    assert "network.bytes_sent" in net.flatten()


def test_hardening_never_worse_and_helps_credential_access():
    from ruleforge.harden import draft_hardened_sigma

    ds = _dataset(benign=1500, repeats=20)
    rng = random.Random(1710)
    base_rules, hard_rules = [], []
    for tid in ("T1003", "T1059.001", "T1071", "T1082", "T1547.001", "T1053.003"):
        atk = ds.by_technique(tid)
        b = draft_sigma(tid, atk, ds.benign)
        h = draft_hardened_sigma(tid, atk, ds.benign, rng=rng)
        if b:
            base_rules.append(b)
        if h:
            hard_rules.append(h)
    base = {s.attack_id: s for s in score_ruleset(base_rules, ds.attack, ds.benign)}
    hard = {s.attack_id: s for s in score_ruleset(hard_rules, ds.attack, ds.benign)}

    # Hardening must not reduce mean evasion resistance across techniques.
    shared = sorted(set(base) & set(hard))
    mean_b = sum(base[t].evasion_res for t in shared) / len(shared)
    mean_h = sum(hard[t].evasion_res for t in shared) / len(shared)
    assert mean_h >= mean_b - 1e-9, (mean_b, mean_h)

    # Credential access is the showcase win: better evasion AND lower FP.
    assert hard["T1003"].evasion_res >= base["T1003"].evasion_res
    assert hard["T1003"].fp_rate <= base["T1003"].fp_rate + 1e-9


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for fn in fns:
        try:
            fn()
            print(f"PASS {fn.__name__}")
        except AssertionError as e:
            failed += 1
            print(f"FAIL {fn.__name__}: {e}")
    print(f"\n{len(fns) - failed}/{len(fns)} passed")
    sys.exit(1 if failed else 0)
