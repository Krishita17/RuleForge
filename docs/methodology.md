# RuleForge — Methodology & Evaluation

## Metrics

For every rule and every ATT&CK technique the scoring engine
(`ruleforge/scoring.py`) computes:

| Metric | Definition | Good |
|--------|------------|------|
| **Coverage** | TP rate = fraction of the technique's attack events the rule fires on | → 1.0 |
| **FP rate** | fraction of benign events the rule fires on | → 0.0 |
| **Evasion resistance** | mean over mutation types of the fraction of mutated attack variants still detected | → 1.0 |
| **Quality** | `0.45·coverage + 0.25·evasion + 0.30·(1 − FP)` | → 1.0 |

The **coverage vs FP tradeoff** is the heart of the method: a rule with perfect
coverage and a 20% FP rate is useless in production. RuleForge makes that
tradeoff a number by measuring FP against a realistic benign backdrop.

## The ML-assisted drafter (kept honest)

The "ML" layer is **supervised feature selection by information gain** over an
interpretable predicate vocabulary — not a black box:

1. **Featurize** each event into candidate predicates already in Sigma
   `field|op|value` form (e.g. `process.command_line|contains|-enc`,
   `network.beacon_interval|lte|35`).
2. **Rank** predicates by mutual information between "predicate present" and the
   attack label, breaking ties by attack-precision and support.
3. **Draft** a rule from the top few high-precision predicates, grouped by field
   into one `selection` map.
4. **Human in the loop:** the analyst reviews the ranked predicates and the
   drafted rule before adoption. This is the correct, honest framing.

Why information gain instead of a deep model: the output must be a *rule a human
can read and a SIEM can run*. Interpretable predicate ranking yields exactly
that, and it is cheap and reproducible.

## Evasion study (the arms race)

The mutator (`ruleforge/mutator.py`) applies six behavior-preserving mutation
classes — `rename_binary`, `case_obfuscate`, `flag_reorder`, `env_indirection`,
`timing`, `reencode`. Evasion resistance reports, per rule, the fraction of
variants of each class still caught. A rule that only matches a literal binary
name collapses under `rename_binary`; a rule anchored on behavior survives.

## Evaluation questions this lab answers

- **Coverage:** does the rule fire on the attack it targets?
- **False positives:** how noisy is it against realistic benign activity?
- **Evasion resistance:** how many mutation classes defeat it?
- **ML-drafting value:** do ML-drafted rules match or beat hand-written and
  public rules on the coverage/FP tradeoff?
- **FP robustness:** does the FP rate stay flat as benign-noise volume grows?
- **Sim-to-real (Tier 2):** do rules built on synthetic telemetry hold up on
  real captures? (report the gap)
- **ATT&CK coverage:** where do detection gaps cluster?

## Evasion-aware auto-hardening

`ruleforge/harden.py` treats the mutator as an adversary in the drafting loop
(adversarial augmentation). It builds an augmented positive set from the original
attack events plus behavior-preserving mutated variants, then selects predicates
that are (a) high-precision on the original attack, (b) low FP against benign,
and (c) *mutation-invariant* — high recall across the augmented set. Because
predicates are AND-ed, a rule is only as robust as its weakest predicate, so
hardening admits only the top recall tier and orders it by information gain. The
result is re-scored against the mutation suite to quantify the gain, and the
method is honest about fundamental evasions (e.g. breaking a beacon's cadence)
that no single-event rule can recover.

## ATT&CK Navigator export

`ruleforge/navigator.py` writes an ATT&CK Navigator layer JSON, scoring each
covered technique 0–100 from its best rule's coverage / evasion / (1 − FP) so
detection posture is viewable on the official ATT&CK matrix.

## Reproducibility

Everything is seeded (`--seed`, default 1710). `python run_pipeline.py` +
`python figures/make_figures.py` regenerates every number and figure in this
repo from scratch, offline.
