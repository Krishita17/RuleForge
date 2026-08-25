/*
   RuleForge sample YARA rules.
   These match BENIGN lab marker artifacts only — no real malware signatures.
   The lab's scoring engine uses a YARA-lite evaluator (ruleforge/yara_lite.py)
   with the same strings/condition shape; these .yar files show the real syntax.

   Author: Krishita Sanjay Choksi
   License: MIT
*/

rule RuleForge_Dropper_Marker
{
    meta:
        author      = "Krishita Sanjay Choksi"
        description = "Benign marker dropped by the T1105 ingress-tool emulation"
        attack_id   = "T1105"
        reference   = "https://attack.mitre.org/techniques/T1105/"
    strings:
        $marker = "RULEFORGE_DROPPER_MARKER" ascii
        $path   = "/tmp/rf_marker" ascii
    condition:
        any of them
}

rule RuleForge_Cron_Persistence_Marker
{
    meta:
        author      = "Krishita Sanjay Choksi"
        description = "Benign marker for the T1053.003 cron-persistence emulation"
        attack_id   = "T1053.003"
        reference   = "https://attack.mitre.org/techniques/T1053/003/"
    strings:
        $marker = "RULEFORGE_CRON_MARKER" ascii
        $path   = "/etc/cron.d/ruleforge" ascii
    condition:
        any of them
}
