"""Naive 'community-style' baseline rules for benchmarking.

These stand in for broad public rules that key on a single obvious indicator.
They intentionally over-match (higher FP) so the scoreboard can show what the
hand-written and ML-drafted rules buy you on the coverage/FP tradeoff. If you
fetch the real public Sigma repo (scripts/fetch_public_rules.sh), load those
with ``source='public'`` instead.
"""

from __future__ import annotations

from typing import List

from .sigma import SigmaRule


def public_baselines() -> List[SigmaRule]:
    defs = [
        {
            "title": "Public: any powershell.exe",
            "id": "pub-t1059-001",
            "detection": {
                "selection": {"process.name|endswith": "powershell.exe"},
                "condition": "selection",
            },
            "attack_id": "T1059.001",
            "tags": ["attack.t1059.001"],
        },
        {
            "title": "Public: discovery tool by name",
            "id": "pub-t1082",
            "detection": {
                "selection": {
                    "process.name|endswith": ["systeminfo.exe", "whoami.exe", "net.exe"]
                },
                "condition": "selection",
            },
            "attack_id": "T1082",
            "tags": ["attack.t1082"],
        },
        {
            "title": "Public: any Run key write",
            "id": "pub-t1547-001",
            "detection": {
                "selection": {"registry.key|contains": "\\Run"},
                "condition": "selection",
            },
            "attack_id": "T1547.001",
            "tags": ["attack.t1547.001"],
        },
        {
            "title": "Public: any cat of a file",
            "id": "pub-t1003",
            "detection": {
                "selection": {"process.name|endswith": "cat"},
                "condition": "selection",
            },
            "attack_id": "T1003",
            "tags": ["attack.t1003"],
        },
        {
            "title": "Public: any 443 connection",
            "id": "pub-t1071",
            "detection": {
                "selection": {"network.dest_port|equals": 443},
                "condition": "selection",
            },
            "attack_id": "T1071",
            "tags": ["attack.t1071"],
        },
    ]
    return [SigmaRule.from_dict(d, source="public") for d in defs]
