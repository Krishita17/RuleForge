# 🔨 RuleForge

**A purple-team detection-engineering lab with ML-assisted Sigma/YARA rule generation.**

Run an attack, capture its telemetry, write a detection, and *prove* it fires on
the attack but not on benign activity — then score every rule for **coverage**,
**false-positive rate**, and **evasion-robustness**. RuleForge closes the
red → blue loop with real measurement instead of vibes.

> Forge detection rules in the fire of real attacks. The lab is the forge where
> red and blue meet.

[![CI](https://github.com/Krishita17/RuleForge/actions/workflows/ci.yml/badge.svg)](https://github.com/Krishita17/RuleForge/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)
![Type](https://img.shields.io/badge/focus-blue--team%20%7C%20detection--engineering-6f42c1)

**Author:** Krishita Sanjay Choksi · sole contributor · MIT licensed

---

## Why this exists

Most detection tutorials *show you a rule*. Almost none give you a harness that
**quantifies** a rule's true-positive coverage, its false-positive rate against
realistic benign noise, and how easily an attacker can evade it. That
measurement layer is the contribution.

RuleForge is a self-contained, reproducible lab that:

1. **Runs a taxonomy of ATT&CK-mapped attacks** (benign *behavior* emulations —
   no malware) and auto-captures their telemetry.
2. **Generates realistic benign noise** so false positives are measured against
   reality, not silence.
3. **ML-drafts candidate Sigma/YARA rules** from what statistically separates
   attack telemetry from benign.
4. **Auto-hardens rules against evasion** by putting the mutator in the drafting
   loop (adversarial augmentation → mutation-invariant rule selection).
5. **Scores every rule** — coverage, FP rate, and evasion-robustness — maps
   results onto MITRE ATT&CK, and exports an **ATT&CK Navigator layer**.

Everything runs **offline** on synthetic telemetry, so anyone who clones the
repo reproduces every number and figure with two commands — no VM required.

---

## Headline result — the detection scoreboard

For each rule: **coverage vs false-positive rate**, colored by source
(hand-written / ML-drafted / public-style baseline).

![Detection scoreboard](figures/detection_scoreboard.png)

Hand-written and ML-drafted rules cluster in the **usable zone** (FP ≈ 0, coverage = 1).
Naive "public-style" rules achieve the same coverage but bleed false positives —
up to **20.9% FP** for a broad *"any :443 connection"* C2 rule vs **0.0%** for the
behavior-anchored beacon rule. *That* gap is the whole point of detection
engineering, and RuleForge makes it a number.

| ATT&CK coverage | Evasion arms race |
|---|---|
| ![coverage heatmap](figures/attack_coverage_heatmap.png) | ![evasion](figures/evasion_resistance.png) |

> **A real finding from the shipped run:** the ML-drafted PowerShell rule
> survived the `rename_binary` mutation (**1.00**) while the hand-written rule —
> which required the literal image name `powershell.exe` — collapsed to **0.00**.
> Anchoring on *behavior* (`-enc`, hidden window) beats anchoring on the binary.
> The scoreboard surfaces exactly this kind of brittleness automatically.

Full numbers: [docs/sample_report.md](docs/sample_report.md).

---

## Quickstart

```bash
git clone https://github.com/Krishita17/RuleForge.git
cd RuleForge
pip install -r requirements.txt

python run_pipeline.py --out artifacts      # generate -> diff -> draft -> score
python figures/make_figures.py --artifacts artifacts --out figures   # charts
```

Or with make:

```bash
make install && make all
```

Outputs land in `artifacts/` (`telemetry.jsonl`, `scores.json`, `coverage.json`,
`attack_navigator_layer.json`, `detection_report.md`) and `figures/` (five PNGs).
The core pipeline needs only **PyYAML**; figures add **matplotlib**/**numpy**.

Run the tests:

```bash
python tests/test_pipeline.py
```

---

## How it works

```mermaid
flowchart LR
    A[Attack runner<br/>ATT&CK emulations] --> C[Telemetry collector]
    B[Benign generator<br/>dev/admin/browser noise] --> C
    C --> D[Diff engine<br/>mutual-information ranking]
    D --> R[ML rule drafter<br/>Sigma + YARA]
    R --> S[Scoring engine<br/>coverage / FP / evasion]
    M[Attack mutator] --> S
    A -. ground truth .-> S
    S --> O[Report + dashboard + figures]
```

1. **Attack runner** (`ruleforge/attacks.py`) emits ATT&CK-mapped benign
   emulations, each labeled with its technique id (ground truth).
2. **Benign generator** (`ruleforge/benign.py`) emits realistic normal noise.
3. **Diff engine** (`ruleforge/diff_engine.py`) ranks discriminating predicates
   by **mutual information** between "predicate present" and "event is attack".
4. **Rule drafter** (`ruleforge/rule_drafter.py`) turns top predicates into a
   candidate Sigma/YARA rule — **human-in-the-loop review** follows.
5. **Mutator** (`ruleforge/mutator.py`) produces evasive variants
   (rename / obfuscate / reorder / env-indirection / timing / re-encode).
6. **Scoring engine** (`ruleforge/scoring.py`) runs each rule against attack
   (coverage), benign (FP) and mutated (evasion) telemetry.

Full walkthrough: [docs/architecture.md](docs/architecture.md) ·
[docs/methodology.md](docs/methodology.md).

---

## The ML-assisted drafter (kept honest)

The "ML" layer is **supervised feature selection by information gain** over an
*interpretable predicate vocabulary* — not a black box. The output has to be a
rule a human can read and a SIEM can run, so the drafter:

1. featurizes each event into candidate predicates already in Sigma
   `field|op|value` form (e.g. `process.command_line|contains|-enc`),
2. ranks them by mutual information with the attack label,
3. drafts a rule from the top few high-precision predicates, and
4. hands it to the analyst to review.

On the shipped dataset, ML-drafted rules **match or beat** hand-written and
public rules on the coverage/FP tradeoff for every covered technique — and, as
noted above, occasionally find a *more* evasion-robust anchor than the human did.

---

## Evasion-aware auto-hardening (the arms-race, closed)

A rule drafted from *clean* telemetry often anchors on a fragile feature that a
one-line mutation defeats. The **hardening engine** (`ruleforge/harden.py`) puts
the mutator *in the drafting loop* — adversarial augmentation for interpretable
detection rules:

1. augment the positive class with **behavior-preserving mutated variants** of
   every attack event (rename / obfuscate / reorder / env-indirection / re-encode / timing),
2. re-rank predicates on the augmented positives vs benign, keeping only the ones
   that are **high-precision on the original attack *and* mutation-invariant**
   (high recall across the augmented set), and
3. rebuild the rule from those evasion-robust anchors — still a human-readable
   Sigma rule, just one chosen to survive.

![Evasion-aware auto-hardening](figures/hardening_gains.png)

**Shipped result:** hardening the credential-access rule lifts evasion resistance
**0.83 → 1.00** *and* drops its false-positive rate **0.058 → 0.000** — it learns
to drop the fragile `process.name: cat` anchor (which `rename_binary` defeats)
for the mutation-invariant `command_line contains shadow`. And it's **honest
about limits**: the C2 beacon stays at **0.83** because breaking a beacon's
regular cadence with the `timing` mutation is a *fundamental* evasion no
single-event rule can recover — hardening never papers over that.

---

## ATT&CK Navigator layer export

Every run also writes `artifacts/attack_navigator_layer.json`
(`ruleforge/navigator.py`) — a layer you can load straight into the official
[MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Each
covered technique is scored 0–100 from its best rule's coverage / evasion / (1−FP)
and colored red→green, so detection gaps show up on the *real* ATT&CK matrix, not
just inside this repo.

---

## What's in the box — ATT&CK coverage

7 techniques across 5 tactics (full table:
[docs/technique_taxonomy.md](docs/technique_taxonomy.md)):

| Technique | ATT&CK | Tactic | Signature | Rule |
|-----------|--------|--------|-----------|------|
| PowerShell Encoded Command | T1059.001 | Execution | `powershell.exe -enc`, hidden window | Sigma |
| System Information Discovery | T1082 | Discovery | `systeminfo`/`whoami`/`net` from `cmd.exe` | Sigma |
| Registry Run Key Persistence | T1547.001 | Persistence | write to `...\CurrentVersion\Run` | Sigma |
| Cron Job Persistence | T1053.003 | Persistence | write under `/etc/cron.d/` | Sigma |
| OS Credential Access | T1003 | Credential Access | read of shadow-like file | Sigma |
| C2 Beacon | T1071 | Command & Control | small uniform payloads, regular cadence | Sigma |
| Ingress Tool Transfer | T1105 | Command & Control | `curl` download + dropped marker | YARA |

---

## Sample rules

**Sigma** ([`rules/sigma/t1071_c2_beacon.yml`](rules/sigma/t1071_c2_beacon.yml)) —
behavior-anchored beacon detection (0% FP vs 20.9% for the naive port rule):

```yaml
title: Regular Low-Jitter C2 Beacon
logsource:
  category: network_connection
detection:
  selection:
    network.beacon_interval|lte: 35
    network.bytes_sent|lte: 300
    network.dest_port|equals: 443
  condition: selection
tags: [attack.t1071, attack.command-and-control]
```

**YARA** ([`rules/yara/ruleforge_markers.yar`](rules/yara/ruleforge_markers.yar)) —
matches a *benign* lab marker (no real malware signatures):

```yara
rule RuleForge_Dropper_Marker {
    strings:
        $marker = "RULEFORGE_DROPPER_MARKER" ascii
        $path   = "/tmp/rf_marker" ascii
    condition:
        any of them
}
```

Save ML-drafted rules to disk with `python run_pipeline.py --save-drafts`
(→ `rules/sigma/ml_drafted/`).

---

## Repository layout

```
RuleForge/
├── run_pipeline.py            # end-to-end driver (generate→diff→draft→harden→score)
├── ruleforge/                 # library (schema, attacks, diff, drafter, scoring...)
│   ├── harden.py              # evasion-aware auto-hardening (mutation-invariant)
│   └── navigator.py           # ATT&CK Navigator layer export
├── rules/sigma/               # hand-written Sigma rules
├── rules/yara/                # sample YARA rules (benign markers)
├── figures/make_figures.py    # all charts
├── docs/                      # threat model, architecture, methodology, taxonomy
├── data/samples/              # committed telemetry + score samples
├── tests/test_pipeline.py     # smoke + behavior tests
└── scripts/fetch_public_rules.sh
```

---

## Roadmap (tiered)

- **Tier 1 — done (this repo):** synthetic telemetry → diff → ML-drafting →
  scoring (coverage + FP + evasion), benchmarked against public-style baselines.
- **Tier 2 — real lab:** stand up an isolated VM/container target + collector,
  run the real attack library, and report the **sim-to-real gap** (do rules built
  on synthetic telemetry hold up on real captures?).
- **Tier 3 — research (first cut shipped):** the evasion-aware auto-hardening
  loop (`ruleforge/harden.py`) already redrafts rules to survive mutation and
  re-scores the gain. Next: expand to more mutation classes per technique and
  plot the full coverage-vs-evasion frontier across the whole rule set.

---

## Safety & scope

RuleForge is a **defensive / blue-team** tool. The red component exists only to
generate labeled telemetry. It ships **no real malware, exploits, or destructive
actions** — every "attack" is a benign, clearly-labeled behavior emulation, and
YARA test samples match benign marker files. The synthetic pipeline runs fully
offline. Run only in your own isolated lab.

Read the full [threat model](docs/threat_model.md) before extending the lab.

---

## References

- **Sigma** — generic SIEM detection rule format · [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)
- **YARA** — pattern-matching for file/malware detection · [VirusTotal/yara](https://github.com/VirusTotal/yara)
- **MITRE ATT&CK** — adversary technique catalog · [attack.mitre.org](https://attack.mitre.org)
- **Adversary emulation** — Atomic Red Team-style behavior libraries · [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team)
- **Telemetry schema** — Sysmon-style event fields

Public rule sets are fetched (not vendored) via
[`scripts/fetch_public_rules.sh`](scripts/fetch_public_rules.sh) and remain under
their own licenses.

---

## License & attribution

MIT © 2026 **Krishita Sanjay Choksi** — sole contributor. See [LICENSE](LICENSE).
