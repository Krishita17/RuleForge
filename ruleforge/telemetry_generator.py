"""Synthetic telemetry generator.

Produces a labeled event stream mixing attack emulations (from
:mod:`ruleforge.attacks`) with benign noise (from :mod:`ruleforge.benign`).
This is what makes the whole pipeline reproducible without standing up a VM:
anyone who clones the repo can generate a dataset and run the full
attack->diff->draft->score loop offline.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import List, Optional

from .attacks import EmitCtx, build_library
from .benign import generate_benign
from .schema import Event


@dataclass
class GenConfig:
    seed: int = 1710
    benign_events: int = 4000        # volume of benign noise
    attack_repeats: int = 25         # times each technique fires
    techniques: Optional[List[str]] = None  # None = all
    host: str = "lab-host-01"


@dataclass
class Dataset:
    events: List[Event]

    @property
    def attack(self) -> List[Event]:
        return [e for e in self.events if e.label == "attack"]

    @property
    def benign(self) -> List[Event]:
        return [e for e in self.events if e.label == "benign"]

    def by_technique(self, tid: str) -> List[Event]:
        return [e for e in self.events if e.technique == tid]

    def summary(self) -> dict:
        techs = {}
        for e in self.attack:
            techs[e.technique] = techs.get(e.technique, 0) + 1
        return {
            "total": len(self.events),
            "attack": len(self.attack),
            "benign": len(self.benign),
            "per_technique": techs,
        }


def generate(config: GenConfig) -> Dataset:
    """Generate a full labeled dataset from a config."""
    rng = random.Random(config.seed)
    library = build_library()
    if config.techniques:
        library = [t for t in library if t.attack_id in set(config.techniques)]

    events: List[Event] = []

    # Benign backdrop across the whole timeline.
    events.extend(generate_benign(config.benign_events, rng, start=0.0, host=config.host))

    # Interleave attacks at random points on the timeline.
    horizon = max((e.timestamp for e in events), default=1000.0)
    for tech in library:
        for _ in range(config.attack_repeats):
            ctx = EmitCtx(now=rng.uniform(0, horizon), rng=rng, host=config.host)
            events.extend(tech.emit(ctx))

    events.sort(key=lambda e: e.timestamp)
    return Dataset(events=events)
