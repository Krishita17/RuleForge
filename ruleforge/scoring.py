"""Rule scoring engine — the measurement core.

For each rule (and each ATT&CK technique) it computes:
  * coverage      — true-positive rate on the attack telemetry it targets
  * fp_rate       — false-positive rate against realistic benign telemetry
  * evasion_res   — fraction of mutated attack variants still detected
and a combined quality score. Results map back to ATT&CK for a coverage view.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .mutator import mutate_events, MUTATIONS
from .schema import Event
from .sigma import SigmaRule
from .yara_lite import YaraLiteRule


def _rule_matches(rule, ev: Event) -> bool:
    if isinstance(rule, SigmaRule):
        return rule.matches(ev.flatten())
    if isinstance(rule, YaraLiteRule):
        return rule.matches(ev)
    raise TypeError(f"unknown rule type {type(rule)}")


@dataclass
class RuleScore:
    rule_title: str
    attack_id: str
    source: str                 # handwritten | ml-drafted | public
    coverage: float             # TP rate
    fp_rate: float              # FP rate on benign
    evasion_res: float          # fraction of mutations still caught
    n_attack: int
    n_benign: int
    per_mutation: Dict[str, float] = field(default_factory=dict)

    @property
    def quality(self) -> float:
        """Combined score in [0,1]: reward coverage & evasion, punish FPs."""
        return round(
            0.45 * self.coverage + 0.25 * self.evasion_res + 0.30 * (1.0 - self.fp_rate),
            4,
        )


def score_rule(
    rule,
    attack_events: List[Event],
    benign_events: List[Event],
    rng: Optional[random.Random] = None,
    run_evasion: bool = True,
) -> RuleScore:
    rng = rng or random.Random(0)
    attack_id = getattr(rule, "attack_id", "")
    title = getattr(rule, "title", getattr(rule, "name", "rule"))
    source = getattr(rule, "source", "handwritten")

    # Coverage: attack events for this rule's technique (or all attack if untagged).
    targeted = [e for e in attack_events if not attack_id or e.technique == attack_id]
    if not targeted:
        targeted = attack_events
    # A YARA(-lite) file rule can only fire on file artifacts, so score it only
    # against the file_write events of its technique.
    if isinstance(rule, YaraLiteRule):
        file_targeted = [e for e in targeted if e.event_type == "file_write"]
        if file_targeted:
            targeted = file_targeted
    tp = sum(1 for e in targeted if _rule_matches(rule, e))
    coverage = tp / len(targeted) if targeted else 0.0

    # False positives against benign noise
    fp = sum(1 for e in benign_events if _rule_matches(rule, e))
    fp_rate = fp / len(benign_events) if benign_events else 0.0

    per_mutation: Dict[str, float] = {}
    evasion_res = 0.0
    if run_evasion and targeted:
        for mt in MUTATIONS:
            variants = mutate_events(targeted, rng, mutations=[mt])
            caught = sum(1 for _, ev in variants if _rule_matches(rule, ev))
            per_mutation[mt] = caught / len(variants) if variants else 0.0
        evasion_res = sum(per_mutation.values()) / len(per_mutation) if per_mutation else 0.0

    return RuleScore(
        rule_title=title, attack_id=attack_id, source=source,
        coverage=round(coverage, 4), fp_rate=round(fp_rate, 4),
        evasion_res=round(evasion_res, 4),
        n_attack=len(targeted), n_benign=len(benign_events),
        per_mutation={k: round(v, 4) for k, v in per_mutation.items()},
    )


def score_ruleset(
    rules: List,
    attack_events: List[Event],
    benign_events: List[Event],
    seed: int = 0,
    run_evasion: bool = True,
) -> List[RuleScore]:
    rng = random.Random(seed)
    return [
        score_rule(r, attack_events, benign_events, rng=rng, run_evasion=run_evasion)
        for r in rules
    ]
