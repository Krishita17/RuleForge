"""Attack-vs-benign telemetry diff engine + ML feature ranking.

Given the attack telemetry for one ATT&CK technique and the benign baseline,
this surfaces the *discriminating predicates* — the candidate Sigma conditions a
good rule should key on. Each event is turned into a bag of candidate predicates
(already in ``field|op|value`` form so drafting is trivial). Predicates are then
ranked by mutual information between "predicate present" and "event is attack".

This is the "ML-assisted" layer, kept honest: it is supervised feature selection
by information gain over an interpretable predicate vocabulary, not a black box.
The analyst reviews the ranked predicates and the drafted rule — human in the
loop by design.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict, List, Set

from .schema import Event


_TOKEN_RE = re.compile(r"[A-Za-z0-9_.\-/\\:]+")

# Command-line tokens that are pure noise and never make good rule anchors.
_STOP = {"-", "--", "/f", "/v", "/t", "/d", "-o", "-s", "-m", "'wip'"}


def featurize(ev: Event) -> Set[str]:
    """Turn one event into a set of candidate detection predicates."""
    feats: Set[str] = set()
    et = ev.event_type
    feats.add(f"event_type|equals|{et}")

    if et == "process_creation":
        if ev.process_name:
            feats.add(f"process.name|endswith|{ev.process_name}")
        if ev.parent_name:
            feats.add(f"process.parent_name|endswith|{ev.parent_name}")
        for tok in _TOKEN_RE.findall(ev.command_line):
            if tok.lower() in _STOP or len(tok) < 2:
                continue
            feats.add(f"process.command_line|contains|{tok}")
    elif et == "network_connection":
        if ev.dest_port:
            feats.add(f"network.dest_port|equals|{ev.dest_port}")
        # beacon shape: small, uniform payloads on a regular cadence
        if ev.bytes_sent and ev.bytes_sent <= 300:
            feats.add("network.bytes_sent|lte|300")
        if 25.0 <= ev.beacon_interval <= 35.0:
            feats.add("network.beacon_interval|lte|35")
    elif et == "file_write":
        if ev.file_marker:
            feats.add(f"file.marker|contains|{ev.file_marker}")
        for tok in _TOKEN_RE.findall(ev.target_filename):
            if len(tok) >= 3:
                feats.add(f"file.target_filename|contains|{tok}")
    elif et == "registry_set":
        for tok in _TOKEN_RE.findall(ev.registry_key):
            if len(tok) >= 3:
                feats.add(f"registry.key|contains|{tok}")
        if ev.command_line:
            for tok in _TOKEN_RE.findall(ev.command_line):
                if tok.lower() not in _STOP and len(tok) >= 3:
                    feats.add(f"process.command_line|contains|{tok}")
    return feats


@dataclass
class RankedPredicate:
    predicate: str          # "field|op|value"
    mutual_info: float
    p_attack: float         # P(predicate | attack)
    p_benign: float         # P(predicate | benign)
    support: int            # attack events containing it

    @property
    def field(self) -> str:
        return self.predicate.split("|")[0]


def _mutual_information(a: int, n_attack: int, b: int, n_benign: int) -> float:
    """MI between a binary predicate and the attack label.

    a = attack events with predicate, b = benign events with predicate.
    """
    n = n_attack + n_benign
    if n == 0:
        return 0.0
    mi = 0.0
    # 2x2 contingency table: (present/absent) x (attack/benign)
    table = {
        ("present", "attack"): a,
        ("absent", "attack"): n_attack - a,
        ("present", "benign"): b,
        ("absent", "benign"): n_benign - b,
    }
    p_present = (a + b) / n
    p_absent = 1.0 - p_present
    p_attack = n_attack / n
    p_benign = n_benign / n
    marg = {
        "present": p_present, "absent": p_absent,
        "attack": p_attack, "benign": p_benign,
    }
    for (x, y), c in table.items():
        if c == 0:
            continue
        pxy = c / n
        denom = marg[x] * marg[y]
        if denom <= 0:
            continue
        mi += pxy * math.log2(pxy / denom)
    return max(mi, 0.0)


def rank_predicates(
    attack_events: List[Event],
    benign_events: List[Event],
    top_k: int = 12,
) -> List[RankedPredicate]:
    """Rank candidate predicates by mutual information with the attack label."""
    n_attack = len(attack_events)
    n_benign = len(benign_events)
    if n_attack == 0:
        return []

    attack_counts: Dict[str, int] = {}
    benign_counts: Dict[str, int] = {}
    for ev in attack_events:
        for f in featurize(ev):
            attack_counts[f] = attack_counts.get(f, 0) + 1
    for ev in benign_events:
        for f in featurize(ev):
            benign_counts[f] = benign_counts.get(f, 0) + 1

    ranked: List[RankedPredicate] = []
    for pred, a in attack_counts.items():
        b = benign_counts.get(pred, 0)
        mi = _mutual_information(a, n_attack, b, n_benign)
        ranked.append(
            RankedPredicate(
                predicate=pred,
                mutual_info=mi,
                p_attack=a / n_attack,
                p_benign=(b / n_benign) if n_benign else 0.0,
                support=a,
            )
        )
    # Prefer high MI, then high attack-precision, then broad support.
    ranked.sort(key=lambda r: (r.mutual_info, r.p_attack - r.p_benign, r.support), reverse=True)
    return ranked[:top_k]
