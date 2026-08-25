"""Benign activity generator.

The unsung hero of the lab: without realistic normal noise every rule looks
perfect. This produces developer/admin/browser/update telemetry that overlaps
with attack telemetry in *some* features (so naive rules generate false
positives) while differing in the discriminating ones.
"""

from __future__ import annotations

import random
from typing import List

from .schema import Event


_DEV_COMMANDS = [
    ("/usr/bin/git", "git", "git status"),
    ("/usr/bin/git", "git", "git commit -m 'wip'"),
    ("/usr/bin/python3", "python3", "python3 build.py --release"),
    ("/usr/bin/make", "make", "make -j8 all"),
    ("/usr/bin/node", "node", "node server.js"),
    ("/usr/bin/gcc", "gcc", "gcc -O2 -o app main.c"),
    ("/usr/bin/cat", "cat", "cat README.md"),
    ("/usr/bin/curl", "curl", "curl -s https://registry.npmjs.org/express"),
]

_ADMIN_COMMANDS = [
    ("C:\\Windows\\System32\\systeminfo.exe", "systeminfo.exe", "systeminfo"),
    ("C:\\Windows\\System32\\whoami.exe", "whoami.exe", "whoami"),
    ("/usr/bin/apt", "apt", "apt-get update"),
    ("/usr/bin/systemctl", "systemctl", "systemctl restart nginx"),
    (
        "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "powershell.exe",
        "powershell.exe -Command Get-Process",
    ),
]

_BROWSER_HOSTS = [
    ("140.82.112.3", 443, 5200),   # github
    ("142.250.72.14", 443, 8100),  # google
    ("151.101.1.69", 443, 3300),   # cdn
]


def generate_benign(
    n: int,
    rng: random.Random,
    start: float = 0.0,
    host: str = "lab-host-01",
) -> List[Event]:
    """Generate ``n`` benign events spread over a workday-like timeline."""
    events: List[Event] = []
    now = start
    for _ in range(n):
        roll = rng.random()
        now += rng.uniform(0.5, 4.0)
        if roll < 0.45:
            img, name, cmd = rng.choice(_DEV_COMMANDS)
            events.append(
                Event(
                    timestamp=now, event_type="process_creation", host=host,
                    user=rng.choice(["dev", "analyst", "ci"]),
                    image=img, process_name=name, command_line=cmd,
                    parent_image="/bin/bash", parent_name=rng.choice(["bash", "zsh", "sh"]),
                    pid=rng.randint(2000, 9000), ppid=rng.randint(500, 1999),
                    label="benign",
                )
            )
        elif roll < 0.70:
            img, name, cmd = rng.choice(_ADMIN_COMMANDS)
            events.append(
                Event(
                    timestamp=now, event_type="process_creation", host=host,
                    user="admin", image=img, process_name=name, command_line=cmd,
                    parent_image="explorer.exe", parent_name="explorer.exe",
                    pid=rng.randint(2000, 9000), ppid=rng.randint(500, 1999),
                    label="benign",
                )
            )
        elif roll < 0.90:
            ip, port, b = rng.choice(_BROWSER_HOSTS)
            events.append(
                Event(
                    timestamp=now, event_type="network_connection", host=host,
                    user="dev", process_name="chrome", image="/opt/google/chrome/chrome",
                    dest_ip=ip, dest_port=port,
                    bytes_sent=rng.randint(b, b + 4000),   # large, variable
                    beacon_interval=rng.uniform(0.1, 20.0),  # irregular
                    label="benign",
                )
            )
        else:
            # routine benign file writes (build artifacts, logs)
            fname = rng.choice(
                ["/tmp/build.log", "/home/dev/app.o", "/var/log/app.log", "/tmp/cache.tmp"]
            )
            events.append(
                Event(
                    timestamp=now, event_type="file_write", host=host, user="dev",
                    target_filename=fname, file_marker="BUILD_ARTIFACT",
                    process_name="make", label="benign",
                )
            )
    return events
