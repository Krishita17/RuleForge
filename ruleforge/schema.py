"""Normalized telemetry event schema for RuleForge.

Every producer (attack runner, benign generator, real collector) emits events
in this one shape so the diff engine, matchers and scorer can treat all sources
uniformly. The schema is intentionally close to a Sysmon / EDR field set so that
Sigma rules written here look like Sigma rules written for a real SIEM.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Optional


EVENT_TYPES = (
    "process_creation",
    "file_write",
    "network_connection",
    "registry_set",
)


@dataclass
class Event:
    """A single normalized telemetry event.

    Attributes mirror common EDR fields. `label` and `technique` are ground
    truth used only for scoring; a detection rule never sees them.
    """

    timestamp: float
    event_type: str
    host: str = "lab-host-01"
    user: str = "user"

    # process_creation fields
    image: str = ""            # full path to the executable
    process_name: str = ""     # basename of the image
    command_line: str = ""
    parent_image: str = ""
    parent_name: str = ""
    pid: int = 0
    ppid: int = 0

    # file_write fields
    target_filename: str = ""
    file_marker: str = ""      # benign content marker (never real malware)

    # network_connection fields
    dest_ip: str = ""
    dest_port: int = 0
    bytes_sent: int = 0
    beacon_interval: float = 0.0

    # registry_set fields
    registry_key: str = ""
    registry_value: str = ""

    # ground truth (scoring only)
    label: str = "benign"           # "attack" | "benign"
    technique: Optional[str] = None  # ATT&CK id, e.g. "T1059.001"

    def flatten(self) -> Dict[str, Any]:
        """Return a flat dotted-key view used by the Sigma matcher.

        Example keys: ``process.command_line``, ``process.image``,
        ``file.target_filename``, ``network.dest_port``.
        """
        return {
            "event_type": self.event_type,
            "host": self.host,
            "user": self.user,
            "process.image": self.image,
            "process.name": self.process_name,
            "process.command_line": self.command_line,
            "process.parent_image": self.parent_image,
            "process.parent_name": self.parent_name,
            "file.target_filename": self.target_filename,
            "file.marker": self.file_marker,
            "network.dest_ip": self.dest_ip,
            "network.dest_port": self.dest_port,
            "network.bytes_sent": self.bytes_sent,
            "network.beacon_interval": self.beacon_interval,
            "registry.key": self.registry_key,
            "registry.value": self.registry_value,
        }

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Event":
        known = {f: d[f] for f in cls.__dataclass_fields__ if f in d}
        return cls(**known)


def events_to_jsonl(events, path) -> None:
    import json

    with open(path, "w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev.to_dict()) + "\n")


def events_from_jsonl(path):
    import json

    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(Event.from_dict(json.loads(line)))
    return out
