"""A compact, faithful-enough Sigma evaluator.

This is not the full Sigma spec — it is a teaching-lab subset large enough to
express and evaluate the rules RuleForge writes, against the flattened event
view from :meth:`ruleforge.schema.Event.flatten`.

Supported:
  * ``detection`` with one or more named selection maps
  * field modifiers: ``contains``, ``startswith``, ``endswith``, ``re``,
    ``all`` (as ``field|contains|all``), and numeric ``lt``/``lte``/``gt``/``gte``
  * value lists (OR within a field), multiple fields in a map (AND)
  * ``condition`` grammar: identifiers, ``and``, ``or``, ``not``, parentheses,
    ``1 of <prefix>*`` and ``all of <prefix>*``
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List


# --------------------------------------------------------------------------- #
# Field-level predicate evaluation
# --------------------------------------------------------------------------- #
def _as_str(v: Any) -> str:
    return "" if v is None else str(v)


def _match_field(spec_key: str, spec_val: Any, event: Dict[str, Any]) -> bool:
    parts = spec_key.split("|")
    field_name = parts[0]
    mods = parts[1:]
    require_all = "all" in mods
    mods = [m for m in mods if m != "all"]
    op = mods[0] if mods else "equals"

    actual = event.get(field_name)
    values = spec_val if isinstance(spec_val, list) else [spec_val]

    def one(val: Any) -> bool:
        if op in ("lt", "lte", "gt", "gte"):
            try:
                a = float(actual)
                b = float(val)
            except (TypeError, ValueError):
                return False
            return {
                "lt": a < b, "lte": a <= b, "gt": a > b, "gte": a >= b,
            }[op]
        a = _as_str(actual)
        b = _as_str(val)
        if op == "equals":
            return a.lower() == b.lower()
        if op == "contains":
            return b.lower() in a.lower()
        if op == "startswith":
            return a.lower().startswith(b.lower())
        if op == "endswith":
            return a.lower().endswith(b.lower())
        if op == "re":
            return re.search(b, a) is not None
        return False

    results = [one(v) for v in values]
    return all(results) if require_all else any(results)


def _match_selection(selection: Any, event: Dict[str, Any]) -> bool:
    # A selection is a dict (AND over fields) or a list of dicts (OR).
    if isinstance(selection, list):
        return any(_match_selection(s, event) for s in selection)
    if isinstance(selection, dict):
        return all(_match_field(k, v, event) for k, v in selection.items())
    return False


# --------------------------------------------------------------------------- #
# Condition expression evaluation (tiny recursive-descent parser)
# --------------------------------------------------------------------------- #
class _CondParser:
    def __init__(self, tokens: List[str], sel_results: Dict[str, bool]):
        self.toks = tokens
        self.i = 0
        self.sel = sel_results

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def next(self):
        t = self.toks[self.i]
        self.i += 1
        return t

    def parse(self) -> bool:
        return self._or()

    def _or(self) -> bool:
        val = self._and()
        while self.peek() == "or":
            self.next()
            val = self._and() or val
        return val

    def _and(self) -> bool:
        val = self._not()
        while self.peek() == "and":
            self.next()
            val = self._not() and val
        return val

    def _not(self) -> bool:
        if self.peek() == "not":
            self.next()
            return not self._not()
        return self._atom()

    def _atom(self) -> bool:
        t = self.peek()
        if t == "(":
            self.next()
            val = self._or()
            if self.peek() == ")":
                self.next()
            return val
        # quantifiers: "1 of x*" / "all of x*"
        if t in ("1", "all") and self.i + 2 < len(self.toks) and self.toks[self.i + 1] == "of":
            quant = self.next()      # 1 | all
            self.next()              # of
            target = self.next()     # prefix* or "them"
            matches = self._resolve_prefix(target)
            if quant == "1":
                return any(matches)
            return all(matches) if matches else False
        self.next()
        return self.sel.get(t, False)

    def _resolve_prefix(self, target: str) -> List[bool]:
        if target == "them":
            return list(self.sel.values())
        prefix = target[:-1] if target.endswith("*") else target
        return [v for k, v in self.sel.items() if k.startswith(prefix)]


def _tokenize_condition(cond: str) -> List[str]:
    cond = cond.replace("(", " ( ").replace(")", " ) ")
    return [t for t in cond.split() if t]


# --------------------------------------------------------------------------- #
# Rule object
# --------------------------------------------------------------------------- #
@dataclass
class SigmaRule:
    title: str
    id: str
    detection: Dict[str, Any]
    logsource: Dict[str, Any] = field(default_factory=dict)
    level: str = "medium"
    attack_id: str = ""            # ATT&CK technique this rule targets
    source: str = "handwritten"    # handwritten | ml-drafted | public
    raw: Dict[str, Any] = field(default_factory=dict)

    def matches(self, event_flat: Dict[str, Any]) -> bool:
        selections = {k: v for k, v in self.detection.items() if k != "condition"}
        sel_results = {name: _match_selection(sel, event_flat) for name, sel in selections.items()}
        cond = self.detection.get("condition", "").strip()
        if not cond:
            return any(sel_results.values())
        tokens = _tokenize_condition(cond)
        return _CondParser(tokens, sel_results).parse()

    @classmethod
    def from_dict(cls, d: Dict[str, Any], source: str = "handwritten") -> "SigmaRule":
        tags = d.get("tags", []) or []
        attack_id = ""
        for t in tags:
            if t.lower().startswith("attack.t"):
                attack_id = t.split(".", 1)[1].upper()
                break
        return cls(
            title=d.get("title", "untitled"),
            id=str(d.get("id", d.get("title", "untitled"))),
            detection=d["detection"],
            logsource=d.get("logsource", {}),
            level=d.get("level", "medium"),
            attack_id=d.get("attack_id", attack_id),
            source=source,
            raw=d,
        )


def load_rules_from_dir(path: str, source: str = "handwritten") -> List[SigmaRule]:
    import glob
    import os

    import yaml

    rules = []
    for fp in sorted(glob.glob(os.path.join(path, "*.yml")) + glob.glob(os.path.join(path, "*.yaml"))):
        with open(fp, "r", encoding="utf-8") as fh:
            for doc in yaml.safe_load_all(fh):
                if doc and "detection" in doc:
                    rules.append(SigmaRule.from_dict(doc, source=source))
    return rules
