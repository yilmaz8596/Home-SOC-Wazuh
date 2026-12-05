# Scenario 04 — Screenshot Evidence Manifest

**Verified event:** `Windows11-Host`, Sysmon Event ID 1, Wazuh rule `100103` Level 5, December 5, 2026 at 19:51:34 Türkiye time.

| Screenshot | Observed content | Limitations |
|---|---|---|
| [11 — XML rule editor](../screenshots/11_sysmon_rule_100103_editor.webp) | Actual custom rule `100103`, `if_group=sysmon_event1`, filename regex, Level 5 | XML editor alone does not prove alert firing |
| [12 — Rules listing](../screenshots/12_wazuh_custom_rules_100103.webp) | Rule `100103` is loaded in `100103.xml` | A listing proves rule visibility, not event correlation |
| [13 — PowerShell process test](../screenshots/13_powershell_launch_notepad.webp) | `Start-Process notepad.exe` and the opened app | Does not alone prove Sysmon ingestion |
| [14 — Wazuh alert](../screenshots/14_wazuh_sysmon_rule_100103_alert.webp) | Threat Hunting rule `100103`, Level 5, `Windows11-Host`, 19:51 | Selected filtered search result |
| [15 — JSON details](../screenshots/15_wazuh_sysmon_alert_json.webp) | Event source, agent, process/parent fields in expanded alert | Screenshot shows only part of long JSON; curated data complements it |

**Additional source evidence:** The full alert JSON was provided in the conversation and used to prepare [a curated excerpt](04-sysmon-alert-excerpt.json). It showed Sysmon Event ID `1`, timestamp `2026-12-05T16:51:34.741+0000` for the Wazuh alert, executable `Notepad.exe`, parent `powershell.exe`, process GUID, integrity level, and SHA-256.

**Privacy:** These screenshots contain real Windows usernames/hostnames and private IP addresses. Review before sharing in public repositories. No tokens or passwords were observed in the supplied screenshots.
