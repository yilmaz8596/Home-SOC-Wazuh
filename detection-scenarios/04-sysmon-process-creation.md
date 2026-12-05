# Scenario 04 — Sysmon Process Creation Detection with Wazuh SIEM

**Status:** ✅ **Completed and evidence-verified — December 5, 2026**  
**Scope:** Personally managed Windows 11 physical host; benign Notepad execution  
**Detection:** Sysmon **Event ID 1** → Wazuh custom **rule 100103** (**Level 5**)  
**Disposition:** **Benign true positive** (the configured detection worked during an authorized test)

## Executive summary

I completed end-to-end process-creation monitoring on my Windows 11 host using **Microsoft Sysmon**, the **Wazuh agent**, and a **custom Wazuh XML detection rule**. After launching Notepad from PowerShell, Sysmon recorded Event ID `1` with the executable image, command line, parent process, process ID/GUID, user context, integrity level, and SHA-256 hash. Wazuh ingested the event and generated a searchable **Level 5 alert**, `100103`, on agent `Windows11-Host`.

The result verifies a **specific benign detection path**; it does **not** demonstrate malicious execution, generalized Sysmon rule coverage, or production-level tuning. This case is distinct from the earlier authentication investigations on the Windows 10 VM.

## Detection objective and acceptance criteria

**Hypothesis:** When Notepad is launched on the Windows 11 host, Sysmon will create Event ID 1, the Wazuh agent will forward the event-channel record, and custom rule `100103` will match a process-image path ending with `notepad.exe` (case-insensitive).

| Acceptance criterion | Verified evidence | Result |
|---|---|---|
| Custom rule deployed | Rules editor and custom rules listing show rule `100103`, Level 5 | ✅ |
| Controlled process launched | PowerShell `Start-Process notepad.exe` and Notepad window | ✅ |
| Sysmon event ingested | Wazuh exported alert identifies `Microsoft-Windows-Sysmon/Operational`, Event ID `1` | ✅ |
| Wazuh rule fired | Threat Hunting returned `rule.id:100103`, `Windows11-Host`, Level 5 | ✅ |
| Parent–child relationship captured | Event contains PowerShell parent and Notepad child, PIDs and GUIDs | ✅ |

## Lab environment

```mermaid
flowchart LR
    P["Windows 11 physical host<br/>Windows11-Host / agent 002<br/>192.168.224.1"]
    S["Sysmon Event ID 1<br/>Notepad process creation"]
    M["Ubuntu Wazuh Server VM<br/>192.168.224.137<br/>Manager / Indexer / Dashboard"]
    A["Wazuh rule 100103<br/>Level 5 alert"]
    P --> S
    S -->|"Wazuh agent / EventChannel"| M
    M --> A
```

| Component | Observed configuration |
|---|---|
| Windows endpoint | `Windows11-Host`, Wazuh agent ID `002`, IP `192.168.224.1` |
| Wazuh manager | `ubuntuwazuh` on Ubuntu Server VM, previously `192.168.224.137` |
| Event provider / channel | `Microsoft-Windows-Sysmon` / `Microsoft-Windows-Sysmon/Operational` |
| Event type | Process Create, Sysmon Event ID `1` |
| Rule file | `100103.xml` under Wazuh manager's `etc/rules` directory |
| Rule group | `windows`, `sysmon`, `lab_validation`, `process_creation` |

The activity took place on the **Windows 11 physical host**, not the Windows 10 RDP test VM. The Wazuh server is a separate Ubuntu VM.

## 1. Sysmon event-channel configuration

The Wazuh agent on the Windows 11 host monitors Sysmon's Operational event channel:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Place this under the existing root `<ossec_config>` element; do not duplicate it. The corrected event-channel name was verified earlier in the Windows 11 Wazuh agent log. This scenario goes beyond channel initialization by confirming that a Sysmon event produced a Wazuh alert.

[Agent configuration excerpt](../configurations/sysmon-eventchannel.xml)

## 2. Detection rule engineering

The tested custom rule, stored on Wazuh as `100103.xml`, was:

```xml
<group name="windows,sysmon,lab_validation,">
  <rule id="100103" level="5">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)notepad\.exe$</field>
    <description>LAB - Sysmon Event 1: Notepad process creation detected</description>
    <group>process_creation,</group>
  </rule>
</group>
```

- `<if_group>sysmon_event1</if_group>` limits matching to Sysmon process-creation events in that decoded rule group.
- `win.eventdata.image` inspects the actual process-image field; the `(?i)` regex makes the executable-name match case-insensitive.
- `notepad\.exe$` matches any path ending in `notepad.exe`; **it does not validate the file's publisher, signature, location, or trustworthiness**.
- `level="5"` makes this selected test event visible as a Wazuh alert.
- The rule has **no MITRE ATT&CK mapping**, because launching Notepad by itself is not an attack technique.

![Actual Wazuh custom rule XML editor for 100103](../screenshots/11_sysmon_rule_100103_editor.webp)

*Figure 1 — Rules editor displays the installed XML body of rule 100103.*

![Wazuh custom rules listing with 100103 at Level 5](../screenshots/12_wazuh_custom_rules_100103.webp)

*Figure 2 — Rules Manager lists rule 100103 in `100103.xml` alongside the pre-existing custom rules.*

[Portable XML rule](../configurations/100103.xml)

## 3. Controlled process-creation test

On Windows 11, PowerShell executed:

```powershell
Start-Process notepad.exe
```

![PowerShell command to launch Notepad and opened Notepad window](../screenshots/13_powershell_launch_notepad.webp)

*Figure 3 — The controlled command and resulting Notepad window. The screenshot shows elevated Windows PowerShell; this is a **benign lab launch**.*

The Sysmon record also contains the resolved packaged-app process image, which differs from the invocation's `C:\WINDOWS\system32\notepad.exe` command-line path. This is expected to be assessed using both fields, not assumed to be identical.

## 4. Wazuh alert and event evidence

Wazuh Threat Hunting returned one result for `rule.id:100103` in the shown time window.

![Wazuh Threat Hunting custom rule 100103 Level 5 on Windows11-Host](../screenshots/14_wazuh_sysmon_rule_100103_alert.webp)

*Figure 4 — A searchable Wazuh alert: agent `Windows11-Host`, rule ID `100103`, Level 5, December 5, 2026 at 19:51:34 Türkiye time.*

![Expanded Wazuh document details showing Sysmon process metadata](../screenshots/15_wazuh_sysmon_alert_json.webp)

*Figure 5 — Expanded JSON document contains the event source, Wazuh agent identity, and Sysmon metadata. See the curated JSON excerpt for searchable fields.*

### Verified event details

| Field | Observed value |
|---|---|
| Wazuh alert timestamp (UTC) | `2026-12-05T16:51:34.741+0000` |
| Local time (Türkiye, UTC+3) | **2026-12-05 19:51:34.741** |
| Windows event `systemTime` | `2026-12-05T16:51:34.4207360Z` |
| Sysmon `UtcTime` | `2026-12-05 16:51:34.416` |
| Windows Event Record ID | `108166` |
| Process image | `C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2607.14.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe` |
| Command line | `"C:\WINDOWS\system32\notepad.exe"` |
| Parent image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Process ID / Parent Process ID | `75720` / `60644` |
| Integrity level | `High` |
| SHA-256 from Sysmon | `03745E9E21684C0E6D9FDC50D91CAA0935F4BAF50F626C11987AB7D6991D58D1` |
| Alert ID | `1796489494.12165136` |

Additional investigation context in the alert includes:

```text
processGuid       {64e6cfba-4116-6b14-d54c-010000005300}
parentProcessGuid {64e6cfba-400a-6b14-ad4c-010000005300}
processId         75720
parentProcessId   60644
integrityLevel    High
```

The process GUIDs provide stable identities for investigating related Sysmon records, even though Windows process IDs may eventually be reused. The `High` integrity level is a property of the recorded process context; it is not itself evidence of compromise. The SHA-256 is observed telemetry, **not** a signature validation or malware verdict.

**Curated source:** [Scenario 04 alert excerpt](../evidence/04-sysmon-alert-excerpt.json). This file intentionally contains selected values from the user-supplied Wazuh JSON, not an unmodified export.

### Wazuh query

```text
rule.id:100103
```

Filter by `Windows11-Host` and a time range including **December 5, 2026, 19:51 Türkiye time**.

## 5. SOC analysis and disposition

**Initial hypothesis:** Detect a new process whose image name ends in `notepad.exe` and preserve parent process context.

**Analysis:** The process image matches `Notepad.exe`; the parent image is `powershell.exe`, with a command line invoking Notepad. This exactly matches the test activity documented in the PowerShell screenshot. Wazuh recorded the custom rule, Level 5 severity, and parent/child telemetry.

**Disposition:** **Benign true positive.** The rule correctly triggered for an authorized application launch. There is **no evidence here** of malware, persistence, privilege escalation, command-and-control, or lateral movement. The event does not justify labeling PowerShell or Notepad malicious.

**Recommended production follow-up for an unexplained process event:** verify process location and digital signature; evaluate parent process and command-line context; inspect other process/network activity, user and host baseline, timing, and asset criticality; escalate when corroborating malicious indicators exist. Those follow-up actions were **not performed** in this Notepad test and should not be represented as results.

## 6. Detection limitations and next improvements

1. This rule detects **Notepad execution**, not malware. Publishing it as a benign validation detection prevents misleading threat claims.
2. A file named `notepad.exe` in another location could also match; the case-insensitive regex is filename-based, not publisher- or path-verified.
3. The recorded event proves **one matched Sysmon process creation**, not universal Sysmon ingestion or detection coverage.
4. Wazuh Manager and agent must be running and the event channel configured; a local Sysmon event alone does not guarantee a searchable SIEM alert.
5. A Level 5 alert for every Notepad launch can create unwanted production noise. Keep this rule confined to the educational lab or disable it after validation.
6. A single process event does not prove that a security incident occurred. Correlation with additional telemetry would be necessary for a more realistic threat-hunting case.
7. No negative-control test was supplied to prove this rule ignores other executables; add one if extending this lab.

## Evidence index

| Evidence | File |
|---|---|
| Saved rule XML | [100103.xml](../configurations/100103.xml) |
| Rule editor screenshot | [11_sysmon_rule_100103_editor.webp](../screenshots/11_sysmon_rule_100103_editor.webp) |
| Rules Manager screenshot | [12_wazuh_custom_rules_100103.webp](../screenshots/12_wazuh_custom_rules_100103.webp) |
| PowerShell test screenshot | [13_powershell_launch_notepad.webp](../screenshots/13_powershell_launch_notepad.webp) |
| Level 5 alert screenshot | [14_wazuh_sysmon_rule_100103_alert.webp](../screenshots/14_wazuh_sysmon_rule_100103_alert.webp) |
| Expanded JSON screenshot | [15_wazuh_sysmon_alert_json.webp](../screenshots/15_wazuh_sysmon_alert_json.webp) |
| Curated event fields | [04-sysmon-alert-excerpt.json](../evidence/04-sysmon-alert-excerpt.json) |
| Analyst procedure | [Sysmon investigation runbook](../runbooks/04-sysmon-process-monitoring.md) |

## References

- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Wazuh custom rule documentation](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh rules XML syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)

---

**Portfolio takeaway:** Built and tested a custom Wazuh process-creation rule, validated Sysmon event-channel ingestion from a Windows 11 host, reconstructed a PowerShell → Notepad process chain, and documented a defensible SOC disposition supported by screenshots and alert data.
