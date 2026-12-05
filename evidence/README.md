# Evidence Index — Home SOC & Wazuh

This directory distinguishes **actual collected event exports** from **curated summaries reconstructed from the repository's existing case studies**. It avoids claiming that a summary JSON is an original Wazuh event.

| Scenario | Evidence | Provenance |
|---|---|---|
| **01 — File Integrity Monitoring** | [Evidence record](01-file-integrity-evidence.md) · [Summary JSON](01-file-integrity-evidence-summary.json) · [Original screenshot](../screenshots/01_fim_recent_events.png) | Reconstructed from the existing 2026-11-07 case study and screenshot; **not** raw Wazuh export |
| **02 — Failed Windows Authentication** | [Evidence record](02-failed-authentication-evidence.md) · [Summary JSON](02-failed-authentication-evidence-summary.json) · [Wazuh screenshot](../screenshots/04_wazuh_4625_rule_part2.png) · [Windows screenshot](../screenshots/06_windows_failed_login_event_part1.png) | Reconstructed from the existing 2026-11-07 case study and screenshots; **not** raw Wazuh export |
| **03 — RDP Brute-Force Correlation** | [Alert excerpt](03-bruteforce-alert-excerpt.json) · [Evidence checklist](03-screenshot-checklist.md) | Curated extract of a supplied actual Level 10 Wazuh alert, per Scenario 03 case |
| **04 — Sysmon Process Creation** | [Alert excerpt](04-sysmon-alert-excerpt.json) · [Screenshot manifest](04-sysmon-screenshot-manifest.md) | Based on supplied Sysmon Wazuh alert and screenshots; ensure Scenario 04 update is committed |

**Important:** Paths for Scenarios 03–04 refer to files maintained by their separate case-study packages. This recovery package adds only Scenario 01 and 02 evidence plus this index. Do not delete or overwrite existing evidence or screenshots.
