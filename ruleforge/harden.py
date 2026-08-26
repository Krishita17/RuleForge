"""Evasion-aware auto-hardening — mutation-invariant rule drafting.

This is the arms-race payoff. A rule drafted from clean telemetry often anchors
on a fragile feature (a literal binary name, an exact flag) that a one-line
mutation defeats. Hardening treats the mutator as an *adversary in the loop*:

  1. Augment the positive class with mutated variants of every attack event
     (behavior-preserving evasions).
  2. Rank candidate predicates on the *augmented* positives vs benign, and keep
     the ones that are both high-precision on the ORIGINAL attack and
     mutation-invariant (high recall across the augmented set).
  3. Rebuild the rule from those evasion-robust anchors.

This is data-augmentation / adversarial training applied to *interpretable*
detection rules: the output is still a human-readable Sigma rule, but one chosen
to survive the mutations. Some evasions are fundamental (e.g. breaking a
beacon's regular cadence with `timing` makes a single-event rule impossible);
hardening honestly cannot recover those, and the re-scored numbers show it.
"""

from __future__ import annotations

import random
from typing import Dict, List, Optional

from .attacks import LIBRARY
from .diff_engine import featurize, rank_predicates
from .mutator import mutate_events
from .rule_drafter import _pred_to_field_kv
from .schema import Event
from .sigma import SigmaRule


def _augmented_recall(predicate: str, positives: List[Event]) -> float:
    """Fraction of (original + mutated) positive events containing a predicate."""
    if not positives:
        return 0.0
    hits = sum(1 for e in positives if predicate in featurize(e))
    return hits / len(positives)


def draft_hardened_sigma(
    technique_id: str,
    attack_events: List[Event],
    benign_events: List[Event],
    rng: Optional[random.Random] = None,
    min_precision: float = 0.9,
    max_benign: float = 0.05,
    max_predicates: int = 3,
) -> Optional[SigmaRule]:
    """Draft an evasion-hardened Sigma rule via mutation-invariant selection."""
    rng = rng or random.Random(0)
    if not attack_events:
        return None

    # 1) Precision of each predicate on the *original* attack vs benign.
    orig = {r.predicate: r for r in rank_predicates(attack_events, benign_events, top_k=200)}

    # 2) Build the adversarially-augmented positive set and score robustness.
    mutated = [ev for _mt, ev in mutate_events(attack_events, rng)]
    augmented = list(attack_events) + mutated

    candidates = []
    for pred, r in orig.items():
        if r.p_attack < min_precision or r.p_benign > max_benign or r.mutual_info <= 0:
            continue
        recall = _augmented_recall(pred, augmented)
        candidates.append((pred, recall, r.p_attack, r.mutual_info))
    if not candidates:
        return None

    # 3) Keep only the most mutation-invariant anchors. Predicates are AND-ed,
    #    so the rule is only as evasion-robust as its weakest predicate: admit
    #    just the top recall tier, then order that tier by information gain.
    candidates.sort(key=lambda c: (c[1], c[3], c[2]), reverse=True)
    best_recall = candidates[0][1]
    top = [c for c in candidates if c[1] >= best_recall - 1e-9]
    top.sort(key=lambda c: (c[3], c[2]), reverse=True)
    chosen = top[:max_predicates]

    selection: Dict = {}
    for pred, _recall, _prec, _mi in chosen:
        key, value = _pred_to_field_kv(pred)
        if key in selection:
            existing = selection[key]
            existing = existing if isinstance(existing, list) else [existing]
            existing.append(value)
            selection[key] = existing
        else:
            selection[key] = value

    tech = LIBRARY.get(technique_id)
    robustness = round(sum(c[1] for c in chosen) / len(chosen), 3)
    d = {
        "title": f"ML-hardened: {tech.name if tech else technique_id}",
        "id": f"rf-hard-{technique_id.lower().replace('.', '-')}",
        "status": "experimental",
        "description": (
            "Evasion-hardened by RuleForge via mutation-invariant feature "
            f"selection (adversarial augmentation). Anchor robustness={robustness}. "
            "Review before production use."
        ),
        "logsource": {"category": "process_creation"},
        "detection": {"selection": selection, "condition": "selection"},
        "level": "high",
        "tags": [f"attack.{technique_id.lower()}"],
        "attack_id": technique_id,
    }
    return SigmaRule.from_dict(d, source="ml-hardened")
