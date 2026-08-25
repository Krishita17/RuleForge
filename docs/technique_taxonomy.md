# RuleForge — Attack / Technique Taxonomy

Every emulated behavior is mapped to MITRE ATT&CK. Emulations are **benign**
(see [threat_model.md](threat_model.md)).

| Technique | ATT&CK ID | Tactic | Telemetry signature | Rule type | Detected |
|-----------|-----------|--------|---------------------|-----------|:--------:|
| PowerShell Encoded Command | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Execution | `powershell.exe` + `-enc`/`-EncodedCommand`, hidden window | Sigma | ✅ |
| System Information Discovery | [T1082](https://attack.mitre.org/techniques/T1082/) | Discovery | `systeminfo`/`whoami`/`net` spawned from `cmd.exe` | Sigma | ✅ |
| Registry Run Key Persistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Persistence | write to `...\CurrentVersion\Run` | Sigma | ✅ |
| Cron Job Persistence | [T1053.003](https://attack.mitre.org/techniques/T1053/003/) | Persistence | file write under `/etc/cron.d/` | Sigma | ✅ |
| OS Credential Access | [T1003](https://attack.mitre.org/techniques/T1003/) | Credential Access | read of a shadow-like credential file | Sigma | ✅ |
| C2 Beacon | [T1071](https://attack.mitre.org/techniques/T1071/) | Command & Control | small, uniform payloads on a regular ~30s cadence | Sigma | ✅ |
| Ingress Tool Transfer | [T1105](https://attack.mitre.org/techniques/T1105/) | Command & Control | `curl` download + dropped marker file | YARA | ✅ |

**Coverage:** 7 techniques across 5 ATT&CK tactics (Execution, Discovery,
Persistence, Credential Access, Command & Control). Extend the library in
`ruleforge/attacks.py` — add a `Technique`, and the diff → draft → score loop
picks it up automatically.
