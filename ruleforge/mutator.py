"""Attack mutator — the evasion arms-race engine.

Given an attack event, produce evasive variants that preserve the *behavior* but
change surface features an over-fit rule keys on: rename the binary, obfuscate
the command line (case/quotes/env indirection), insert timing, or re-encode.
Each variant is tagged with its mutation type so the scorer can report which
mutation classes defeat which rules.
"""

from __future__ import annotations

import base64
import copy
import random
from typing import Callable, Dict, List, Tuple

from .schema import Event


def _rename_binary(ev: Event, rng: random.Random) -> Event:
    """Copy/rename the executable to an innocuous name (T1036-style)."""
    m = copy.deepcopy(ev)
    if not m.process_name:
        return m
    alias = rng.choice(["svchost_helper.exe", "update.exe", "python.exe", "sysworker"])
    if m.image:
        m.image = m.image.rsplit("\\", 1)[0].rsplit("/", 1)[0] + ("\\" if "\\" in m.image else "/") + alias
    m.command_line = m.command_line.replace(m.process_name, alias, 1)
    m.process_name = alias
    return m


def _case_obfuscate(ev: Event, rng: random.Random) -> Event:
    """Randomize command-line casing (defeats case-sensitive naive rules)."""
    m = copy.deepcopy(ev)
    m.command_line = "".join(
        c.upper() if rng.random() < 0.5 else c.lower() for c in m.command_line
    )
    return m


def _flag_reorder(ev: Event, rng: random.Random) -> Event:
    """Reorder / expand flags (e.g. -enc -> -EncodedCommand, -w -> -WindowStyle)."""
    m = copy.deepcopy(ev)
    cl = m.command_line
    cl = cl.replace("-enc", "-EncodedCommand").replace("-nop", "-NoProfile")
    cl = cl.replace("-w hidden", "-WindowStyle Hidden")
    parts = cl.split()
    if len(parts) > 3:
        head, tail = parts[0], parts[1:]
        rng.shuffle(tail)
        cl = " ".join([head] + tail)
    m.command_line = cl
    return m


def _env_indirection(ev: Event, rng: random.Random) -> Event:
    """Hide keywords behind environment/quote indirection."""
    m = copy.deepcopy(ev)
    m.command_line = m.command_line.replace("powershell.exe", 'p"o"wershell.exe')
    m.command_line = m.command_line.replace("cat ", "c\"\"at ")
    return m


def _timing(ev: Event, rng: random.Random) -> Event:
    """Insert sleeps / spread events out (defeats burst/rate rules)."""
    m = copy.deepcopy(ev)
    m.timestamp += rng.uniform(120.0, 600.0)
    if m.event_type == "network_connection":
        m.beacon_interval = rng.uniform(45.0, 300.0)   # break the regular cadence
        m.bytes_sent = int(m.bytes_sent * rng.uniform(1.5, 4.0))
    return m


def _reencode(ev: Event, rng: random.Random) -> Event:
    """Re-base64 an encoded payload so literal-string rules miss it."""
    m = copy.deepcopy(ev)
    if "-enc" in m.command_line or "-EncodedCommand" in m.command_line:
        blob = base64.b64encode(rng.randbytes(24)).decode()
        parts = m.command_line.split()
        m.command_line = " ".join(parts[:-1] + [blob]) if len(parts) > 1 else m.command_line
    return m


MUTATIONS: Dict[str, Callable[[Event, random.Random], Event]] = {
    "rename_binary": _rename_binary,
    "case_obfuscate": _case_obfuscate,
    "flag_reorder": _flag_reorder,
    "env_indirection": _env_indirection,
    "timing": _timing,
    "reencode": _reencode,
}


def mutate_events(
    events: List[Event],
    rng: random.Random,
    mutations: List[str] = None,
) -> List[Tuple[str, Event]]:
    """Return (mutation_type, mutated_event) pairs for every event x mutation."""
    mutations = mutations or list(MUTATIONS.keys())
    out: List[Tuple[str, Event]] = []
    for ev in events:
        for mt in mutations:
            out.append((mt, MUTATIONS[mt](ev, rng)))
    return out
