# RuleForge — Architecture

```mermaid
flowchart TD
    subgraph RED[Red - data generation]
        A[Attack runner<br/>ATT&CK-mapped emulations]
        M[Attack mutator<br/>rename / obfuscate / timing / re-encode]
    end
    subgraph LAB[Lab target - synthetic or real]
        T[Isolated target<br/>executes safely]
        B[Benign activity generator<br/>dev / admin / browser noise]
    end
    C[Telemetry collector<br/>normalize to Event schema]
    D[Attack-vs-benign diff engine<br/>mutual-information feature ranking]
    R[ML-assisted rule drafter<br/>Sigma + YARA candidates]
    S[Rule scoring engine<br/>coverage / FP / evasion]
    K[ATT&CK coverage map]
    O[Detection report +<br/>coverage dashboard + figures]

    A -->|labeled attack telemetry| T
    B -->|benign baseline| C
    T --> C
    C --> D
    D --> R
    R --> S
    M -->|evasive variants| S
    A -->|ground truth labels| S
    S --> K
    S --> O
    K --> O
```

## Data flow

1. **Attack runner** emits ATT&CK-mapped, benign *behavior* emulations, each
   labeled with its technique id (ground truth).
2. **Benign generator** emits realistic normal noise so false positives are
   measured against reality, not silence.
3. **Collector** normalizes everything into one `Event` schema
   (`ruleforge/schema.py`), close to a Sysmon/EDR field set.
4. **Diff engine** ranks discriminating predicates by mutual information between
   "predicate present" and "event is attack".
5. **Rule drafter** turns the top predicates into a candidate Sigma or YARA
   rule (human-in-the-loop review follows).
6. **Mutator** produces evasive variants of each attack.
7. **Scoring engine** runs every rule against attack (coverage), benign (FP) and
   mutated (evasion) telemetry, and maps results onto ATT&CK.
8. **Report** renders the scoreboard, coverage map, and figures.

## Module map

| Module | Responsibility |
|--------|----------------|
| `ruleforge/schema.py` | normalized `Event` + flatten view for matching |
| `ruleforge/attacks.py` | ATT&CK-mapped benign behavior emulators |
| `ruleforge/benign.py` | benign activity (FP grounding) |
| `ruleforge/telemetry_generator.py` | mix attack + benign into a labeled dataset |
| `ruleforge/diff_engine.py` | featurize + mutual-information ranking |
| `ruleforge/rule_drafter.py` | ML-assisted Sigma/YARA drafting |
| `ruleforge/sigma.py` | compact Sigma evaluator |
| `ruleforge/yara_lite.py` | YARA-style file-artifact matcher |
| `ruleforge/mutator.py` | evasion variants |
| `ruleforge/scoring.py` | coverage / FP / evasion scoring |
| `ruleforge/attack_matrix.py` | ATT&CK coverage aggregation |
| `ruleforge/report.py` | report + JSON artifacts |
| `run_pipeline.py` | end-to-end Tier-1 driver |
| `figures/make_figures.py` | all charts |
