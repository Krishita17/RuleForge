"""ATT&CK coverage map.

Aggregates rule scores per technique into a coverage status (covered / weak /
gap) so detection gaps are visible at a glance and can be rendered as a heatmap.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

from .attacks import build_library
from .scoring import RuleScore


COVERED, WEAK, GAP = "covered", "weak", "gap"


@dataclass
class TechniqueCoverage:
    attack_id: str
    name: str
    tactic: str
    best_coverage: float
    best_fp_rate: float
    best_evasion: float
    best_source: str
    status: str

    def as_row(self) -> dict:
        return {
            "attack_id": self.attack_id,
            "name": self.name,
            "tactic": self.tactic,
            "coverage": self.best_coverage,
            "fp_rate": self.best_fp_rate,
            "evasion_res": self.best_evasion,
            "best_source": self.best_source,
            "status": self.status,
        }


def _status(cov: float, fp: float) -> str:
    if cov >= 0.9 and fp <= 0.02:
        return COVERED
    if cov >= 0.5:
        return WEAK
    return GAP


def build_coverage(scores: List[RuleScore]) -> List[TechniqueCoverage]:
    library = {t.attack_id: t for t in build_library()}
    # Pick the best rule per technique by quality.
    best: Dict[str, RuleScore] = {}
    for s in scores:
        cur = best.get(s.attack_id)
        if cur is None or s.quality > cur.quality:
            best[s.attack_id] = s

    out: List[TechniqueCoverage] = []
    for tid, tech in library.items():
        s = best.get(tid)
        if s is None:
            out.append(TechniqueCoverage(tid, tech.name, tech.tactic, 0.0, 0.0, 0.0, "none", GAP))
        else:
            out.append(
                TechniqueCoverage(
                    tid, tech.name, tech.tactic,
                    s.coverage, s.fp_rate, s.evasion_res, s.source,
                    _status(s.coverage, s.fp_rate),
                )
            )
    out.sort(key=lambda c: (c.tactic, c.attack_id))
    return out
