"""A minimal YARA-style matcher for file-artifact detection.

Real YARA matches bytes in files. In this lab, file_write events carry a
benign ``file_marker`` and a ``target_filename``; a YARA-lite rule matches on
string conditions over those. This keeps the file-detection half of the loop
runnable with no native yara dependency, while the rule shape mirrors YARA
(strings + a condition). A ``scripts/`` helper can export these to real .yar.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from .schema import Event


@dataclass
class YaraLiteRule:
    name: str
    strings: Dict[str, str]        # $id -> literal or /regex/
    condition: str = "any of them"  # "any of them" | "all of them"
    attack_id: str = ""
    source: str = "handwritten"

    def _string_hit(self, ident: str, text: str) -> bool:
        pat = self.strings[ident]
        if pat.startswith("/") and pat.endswith("/") and len(pat) > 1:
            return re.search(pat[1:-1], text) is not None
        return pat.lower() in text.lower()

    def matches(self, event: Event) -> bool:
        if event.event_type != "file_write":
            return False
        text = f"{event.target_filename} {event.file_marker}"
        hits = {ident: self._string_hit(ident, text) for ident in self.strings}
        if self.condition.strip() == "all of them":
            return all(hits.values())
        return any(hits.values())


def default_yara_rules() -> List[YaraLiteRule]:
    """Hand-written YARA-lite baselines shipped with the repo."""
    return [
        YaraLiteRule(
            name="RuleForge_Dropper_Marker",
            strings={"$m": "RULEFORGE_DROPPER_MARKER", "$p": "/tmp/rf_marker"},
            condition="any of them",
            attack_id="T1105",
            source="handwritten",
        ),
        YaraLiteRule(
            name="RuleForge_Cron_Persistence",
            strings={"$m": "RULEFORGE_CRON_MARKER", "$p": "/cron.d/"},
            condition="any of them",
            attack_id="T1053.003",
            source="handwritten",
        ),
    ]
