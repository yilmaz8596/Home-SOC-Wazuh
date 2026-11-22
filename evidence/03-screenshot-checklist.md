# Scenario 03 — Evidence inventory and submission checklist

This page identifies **actual captured evidence** versus documentation that remains unavailable. All screenshots are copied from the original user-provided PNGs, not recreated or simulated.

## Captured screenshots

| Image | Captured view | What it establishes | What it does not establish |
|---|---|---|---|
| [08 — Baseline authentication failures](../screenshots/08_wazuh_60122_failed_authentication.png) | Threat Hunting, November 21, 2026, ~20:13 (Türkiye time) | Six `60122` Level 5 alerts on `Windows10-SOC` | Does not by itself prove correlation rule 100104 |
| [09 — Custom Level 10 alert](../screenshots/09_wazuh_100104_level10_alert.png) | Threat Hunting, November 21, 2026, ~20:56 (Türkiye time) | One `100104` Level 10 hit, with description and target agent | Does not attribute that burst to an exact Hydra invocation |
| [10 — Custom rule list](../screenshots/10_wazuh_rules_manager_100104.png) | Wazuh Rules Manager, November 22, 2026 | Rule `100104` listed in `local_rules.xml`, Level 10, and group names | Does not display the entire XML (`frequency`, `same_field`, etc.) |

## Supporting structured evidence

- [Sanitized JSON excerpt](03-bruteforce-alert-excerpt.json): exported Wazuh alert with `rule.id=100104`, `level=10`, `frequency=5`, source `192.168.224.129`, and five Windows 4625 event record IDs (`21219`–`21223`).
- [Custom rule XML](../configurations/rdp-bruteforce-rule-100104.xml): portable rule configuration; verify local rule ID uniqueness before reuse.
- [Reproduction helper](../scripts/03-hydra-rdp-bruteforce-lab.sh): fixed-target, six-dummy-password lab script. It is a **reproducible test recipe**, not proof it produced the historical 20:56 alert.

## Useful additional evidence (not supplied)

- [ ] Optional screenshot of the **XML editor contents** in Wazuh Rules Manager to visually confirm `frequency=5`, `timeframe=60`, `if_matched_sid=60122`, and `same_field=win.eventdata.ipAddress`.
- [ ] Optional console capture for a **successful Hydra run that matches the 20:56 event timestamps**. The documented 20:52 attempt failed with FreeRDP connection errors; do not describe it as a successful six-attempt run.
- [ ] Optional expanded Wazuh alert-details screenshot showing source IP, username, event ID, ATT&CK T1110. These are already independently verified in the curated alert JSON.

## Privacy and publication

The screenshots show a private lab IP range and Wazuh UI users. Review these artifacts for usernames, hostnames, browser details, and other identifiers before uploading to a public repository. Never upload real passwords, agent enrollment secrets, or unrelated host telemetry. Avoid suggesting that a tested Wazuh correlation rule equals production-ready brute-force detection.
