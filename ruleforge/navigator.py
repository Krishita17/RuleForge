"""Export RuleForge coverage as a MITRE ATT&CK Navigator layer.

Produces a layer JSON that loads directly into the official ATT&CK Navigator
(https://mitre-attack.github.io/attack-navigator/). Each covered technique is
scored 0-100 by its best rule's quality and colored on a red->green scale, so
detection gaps are visible on the real ATT&CK matrix — not just in this repo.
"""

from __future__ import annotations

import json
from typing import List

from .attack_matrix import TechniqueCoverage


def _score(c: TechniqueCoverage) -> int:
    # blend coverage / evasion / (1-FP) into 0..100
    val = 0.5 * c.best_coverage + 0.25 * c.best_evasion + 0.25 * (1.0 - c.best_fp_rate)
    return int(round(val * 100))


def build_layer(coverage: List[TechniqueCoverage], name: str = "RuleForge Coverage") -> dict:
    techniques = []
    for c in coverage:
        techniques.append({
            "techniqueID": c.attack_id,
            "score": _score(c),
            "color": "",
            "comment": (
                f"coverage={c.best_coverage:.2f} fp={c.best_fp_rate:.3f} "
                f"evasion={c.best_evasion:.2f} src={c.best_source} status={c.status}"
            ),
            "enabled": True,
            "metadata": [
                {"name": "coverage", "value": f"{c.best_coverage:.2f}"},
                {"name": "fp_rate", "value": f"{c.best_fp_rate:.3f}"},
                {"name": "evasion_res", "value": f"{c.best_evasion:.2f}"},
                {"name": "best_source", "value": c.best_source},
            ],
        })

    return {
        "name": name,
        "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Detection coverage produced by the RuleForge lab.",
        "sorting": 0,
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {
            "colors": ["#dc2626", "#facc15", "#16a34a"],
            "minValue": 0,
            "maxValue": 100,
        },
        "legendItems": [
            {"label": "gap (0-49)", "color": "#dc2626"},
            {"label": "weak (50-89)", "color": "#facc15"},
            {"label": "covered (90-100)", "color": "#16a34a"},
        ],
        "metadata": [{"name": "generator", "value": "RuleForge"}],
    }


def write_layer(coverage: List[TechniqueCoverage], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build_layer(coverage), fh, indent=2)
