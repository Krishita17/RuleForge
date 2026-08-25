"""ML-assisted rule drafter.

Consumes the ranked, discriminating predicates from
:mod:`ruleforge.diff_engine` and drafts a candidate Sigma rule (for
log/behavior techniques) or a YARA-lite rule (for file-artifact techniques).

The drafter is deliberately conservative: it selects a small set of high-MI,
high-precision predicates, groups them by field into a single ``selection`` map,
and builds a ``condition``. The analyst then reviews/edits — human in the loop.
"""

from __future__ import annotations

from typing import Dict, List, Optional

from .attacks import LIBRARY
from .diff_engine import RankedPredicate, rank_predicates
from .schema import Event
from .sigma import SigmaRule
from .yara_lite import YaraLiteRule


def _pred_to_field_kv(pred: str):
    field, op, value = pred.split("|", 2)
    key = field if op == "equals" else f"{field}|{op}"
    # numeric coercion for comparison ops / ports
    if op in ("lt", "lte", "gt", "gte") or (op == "equals" and value.isdigit()):
        try:
            value = int(value)
        except ValueError:
            pass
    return key, value


def draft_sigma(
    technique_id: str,
    attack_events: List[Event],
    benign_events: List[Event],
    min_precision: float = 0.9,
    max_predicates: int = 3,
) -> Optional[SigmaRule]:
    """Draft a Sigma rule for a behavior technique from telemetry diffs."""
    ranked = rank_predicates(attack_events, benign_events, top_k=20)
    # Keep only strongly-discriminating, high-precision predicates.
    chosen: List[RankedPredicate] = [
        r for r in ranked
        if r.mutual_info > 0.0 and (r.p_attack - r.p_benign) >= 0.5 and r.p_attack >= min_precision
    ][:max_predicates]
    if not chosen:
        # fall back to the single best predicate so we always produce a candidate
        chosen = ranked[:1]
    if not chosen:
        return None

    selection: Dict = {}
    for r in chosen:
        key, value = _pred_to_field_kv(r.predicate)
        if key in selection:
            existing = selection[key]
            if not isinstance(existing, list):
                existing = [existing]
            existing.append(value)
            selection[key] = existing
        else:
            selection[key] = value

    tech = LIBRARY.get(technique_id)
    title = f"ML-drafted: {tech.name if tech else technique_id}"
    detection = {"selection": selection, "condition": "selection"}
    d = {
        "title": title,
        "id": f"rf-ml-{technique_id.lower().replace('.', '-')}",
        "status": "experimental",
        "description": (
            "Auto-drafted by RuleForge from attack-vs-benign telemetry diffs. "
            "Review before production use."
        ),
        "logsource": {"category": "process_creation"},
        "detection": detection,
        "level": "high",
        "tags": [f"attack.{technique_id.lower()}"],
        "attack_id": technique_id,
    }
    return SigmaRule.from_dict(d, source="ml-drafted")


def draft_yara(
    technique_id: str,
    attack_events: List[Event],
    benign_events: List[Event],
) -> Optional[YaraLiteRule]:
    """Draft a YARA-lite rule from discriminating file-artifact predicates."""
    file_attack = [e for e in attack_events if e.event_type == "file_write"]
    file_benign = [e for e in benign_events if e.event_type == "file_write"]
    ranked = rank_predicates(file_attack, file_benign, top_k=10)
    strings: Dict[str, str] = {}
    idx = 0
    for r in ranked:
        field, op, value = r.predicate.split("|", 2)
        if field in ("file.marker", "file.target_filename") and r.p_attack >= 0.9 and r.p_benign < 0.05:
            strings[f"$s{idx}"] = value
            idx += 1
        if idx >= 3:
            break
    if not strings:
        return None
    return YaraLiteRule(
        name=f"RF_ML_{technique_id.replace('.', '_')}",
        strings=strings,
        condition="any of them",
        attack_id=technique_id,
        source="ml-drafted",
    )


def sigma_to_yaml(rule: SigmaRule) -> str:
    """Render a drafted SigmaRule as a YAML string for saving to rules/sigma/."""
    import yaml

    return yaml.safe_dump(rule.raw, sort_keys=False, default_flow_style=False)
