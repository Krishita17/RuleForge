# RuleForge — Threat Model & Scope

RuleForge is a **defensive detection-engineering and blue-team training** lab.
This document states, unambiguously, what it does and does not do.

## Purpose

The goal is to write and *measure* detections (Sigma / YARA) against
labeled telemetry. The red-team component exists **solely to generate
ground-truth-labeled telemetry** so detections can be developed and scored. The
value of the project is the measured blue-team output, not any offensive
capability.

## Attack realism vs. safety

The attack library **emulates attacker behavior** using benign, clearly-labeled
test payloads:

- a discovery command (`whoami`, `systeminfo`)
- a marker-file write (`RULEFORGE_*_MARKER`)
- a beacon-*shaped* network event to a non-routable documentation IP
  (`203.0.113.0/24`, TEST-NET-3)
- an encoded command line whose payload decodes to a harmless string

It ships **no real malware, no exploits, and no destructive actions.** Every
emulator produces telemetry that *looks like* an attacker footprint so a
detection can key on it — nothing more.

## Isolation

- The synthetic pipeline (Tier 1) runs entirely offline; it performs no network
  I/O and touches nothing outside the repo's `artifacts/` directory.
- The optional real-lab integration (Tier 2) is intended to run in a
  **disposable, offline VM or container the author controls.** Nothing in this
  repo targets external systems.

## Scope limits

- Ships synthetic telemetry generators, benign-payload behavior emulations, and
  detection rules — **not weaponized tooling.**
- YARA test samples match **benign marker files**, not live malware.
- The mutator generates **evasion variants of the benign emulations** to grade
  rule robustness; it does not produce real evasive malware.

## Responsible use

> Run RuleForge only in your own isolated lab. This is a defensive/educational
> tool. Do not point the (optional) real-lab collector at systems you do not own
> or are not explicitly authorized to test.

## Data handling

- No real credentials, no real user data, no real malware are committed.
- Fetched third-party rule sets (`scripts/fetch_public_rules.sh`) are **not
  committed**; they are pulled locally and remain under their own licenses.
