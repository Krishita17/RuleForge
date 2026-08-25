#!/usr/bin/env bash
# Fetch public Sigma and YARA rule sets for benchmarking RuleForge rules
# against community baselines. These are NOT committed to this repo (see
# .gitignore) — you fetch them locally. Respect each project's LICENSE.
#
# Usage:  bash scripts/fetch_public_rules.sh
set -euo pipefail

DEST="external"
mkdir -p "$DEST"

echo "[*] Cloning the public Sigma rules repository (shallow) ..."
if [ ! -d "$DEST/sigma" ]; then
  git clone --depth 1 https://github.com/SigmaHQ/sigma.git "$DEST/sigma"
else
  echo "    already present: $DEST/sigma"
fi

echo "[*] Cloning a public YARA rules collection (shallow) ..."
if [ ! -d "$DEST/yara-rules" ]; then
  git clone --depth 1 https://github.com/Yara-Rules/rules.git "$DEST/yara-rules"
else
  echo "    already present: $DEST/yara-rules"
fi

cat <<'EOF'

[+] Done. Public rule sets are in ./external/
    - Sigma:  external/sigma/rules/
    - YARA:   external/yara-rules/

Load public Sigma rules into the scorer with:
    from ruleforge.sigma import load_rules_from_dir
    pub = load_rules_from_dir("external/sigma/rules/windows/process_creation",
                              source="public")

NOTE: RuleForge's Sigma subset does not implement the full spec, so some
community rules may not parse. Use them as a benchmark on the techniques the
lab covers, and cite: SigmaHQ/sigma and Yara-Rules/rules (see their LICENSEs).
EOF
