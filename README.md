# Home SOC & Security Monitoring Lab | Wazuh

A hands-on **Security Operations Center (SOC) lab** built with **Wazuh SIEM, Windows 10, Ubuntu Server, Kali Linux, and VMware Workstation**. The project demonstrates endpoint log collection, real-time file integrity monitoring, Windows failed-authentication detection, Hydra-driven lab testing, multi-event brute-force correlation, alert triage, and evidence-based incident documentation.

> **Project status:** Three controlled detection scenarios **completed and verified** (November 7 and 21, 2026). Custom Wazuh brute-force rule `100104` generated a Level 10 alert after five correlated failed logons. Windows 11 host Sysmon Event ID 1 and Wazuh event-channel initialization were verified separately; a Sysmon-generated Wazuh alert is **not yet verified**.
>
> **Scope:** Detection and authentication tests used personally managed lab VMs. Windows 11 host monitoring was passive/benign. Observed security alerts represent deliberate, authorized test activity—not a real-world intrusion.

## Project highlights

- Deployed Wazuh Manager, Indexer, and Dashboard on an Ubuntu Server VM; enrolled a Windows 10 Wazuh agent.
- Enabled real-time **File Integrity Monitoring (FIM)** for `C:\SOC-Lab` and observed **three of three** expected changes.
- Generated a controlled NTLM authentication failure and correlated **Windows Event ID 4625** with **Wazuh rule 60122**.
- Captured endpoint and SIEM evidence and documented findings, alert severity, detection limitations, and analyst disposition.
- Designed custom Wazuh correlation rule **100104**, grouping **five Windows 4625 failures from the same source IP**; verified a **Level 10** alert and correct **T1110 (Brute Force)** mapping.
- Identified a **questionable ATT&CK mapping** in the default Wazuh authentication rule rather than accepting it uncritically.

## Lab architecture

```mermaid
flowchart LR
    W["Windows 10 Pro VM<br/>Windows10-SOC<br/>192.168.224.130<br/>Wazuh Agent"]
    U["Ubuntu Server VM<br/>Wazuh Manager / Indexer / Dashboard<br/>192.168.224.137"]
    K["Kali Linux VM<br/>192.168.224.129<br/>Hydra lab tests"]
    W -->|"Wazuh agent traffic · TCP 1514"| U
    K -->|"Authorized RDP authentication tests · TCP 3389"| W
```

| Component | Details |
|---|---|
| Virtualization | VMware Workstation |
| SIEM | Wazuh Manager / Indexer / Dashboard on Ubuntu Server (`ubuntuwazuh`) |
| Monitored endpoint | Windows 10 Pro (`DESKTOP-BJLFGCS`) |
| Wazuh agent | `Windows10-SOC`, agent ID `001`; version `4.14.9` in endpoint logs |
| Lab endpoints | Windows `192.168.224.130` · Wazuh `192.168.224.137` |
| Authorized test host | Kali Linux VM (`192.168.224.129`) |

**Network safety:** The private IPs document the test environment; they do *not* establish that the VMs were isolated at the time of the screenshots. For future vulnerable-target tests, use a suitably isolated VMware lab network and obtain authorization for every target.

## Verified detection scenarios

| ID | Scenario | Windows / endpoint evidence | Wazuh evidence | Result |
|---|---|---|---|---|
| 01 | File created, modified, deleted | `C:\SOC-Lab\test.txt` | Rules **554**, **550**, **553** | ✅ Verified |
| 02 | Failed NTLM network authentication | Security Event **4625**; Logon Type **3** | Rule **60122**, level **5** | ✅ Verified |
| 03 | RDP brute-force correlation using Hydra | Security Event **4625**, five same-source failures | Custom rule **100104**, Level **10**, MITRE **T1110** | ✅ Verified |
| 04 | Sysmon process-creation alert in Wazuh | Windows 11 host Event ID **1** locally | Full SIEM alert proof | ⏳ In progress |

### Scenario 01 — Real-time File Integrity Monitoring

**Objective:** Verify that Wazuh detects creation, modification, and deletion of a benign test file.

**Agent configuration excerpt** (placed inside the *existing* `<syscheck>` block of the Windows agent's `ossec.conf`):

```xml
<directories check_all="yes" realtime="yes">C:\SOC-Lab</directories>
```

**Reproduce on the authorized Windows test VM:**

```powershell
# Run in PowerShell on the Windows test endpoint
New-Item -ItemType Directory -Path 'C:\SOC-Lab' -Force | Out-Null
Set-Content -Path 'C:\SOC-Lab\test.txt' -Value 'Initial SOC test'
Start-Sleep -Seconds 15
Add-Content -Path 'C:\SOC-Lab\test.txt' -Value 'File modification detected'
Start-Sleep -Seconds 15
Remove-Item -Path 'C:\SOC-Lab\test.txt'
```

Allow the initial FIM scan to finish before running the test. A standalone copy is included in [`scripts/01-fim-test.ps1`](scripts/01-fim-test.ps1).

**Observed results (November 7, 2026; local time):**

| Time | Action | Wazuh rule | Level |
|---|---|---|---|
| 08:34:42 | File added | `554` | 5 |
| 08:35:20 | File modified | `550` | 7 |
| 08:35:54 | File deleted | `553` | 7 |

![Three File Integrity Monitoring alerts in the Wazuh dashboard](screenshots/01_fim_recent_events.png)

**SOC finding:** All three anticipated operations produced visible Wazuh FIM alerts. **Disposition:** benign true positives generated by an authorized test. These events prove monitoring of this test directory only; they do not prove full endpoint coverage.

[Full FIM investigation](detection-scenarios/01-file-integrity-monitoring.md)

### Scenario 02 — Windows failed-logon detection

**Objective:** Verify Windows logon auditing, event collection, rule matching, and analyst interpretation of an unsuccessful network authentication.

**Test performed on the Windows VM:**

```powershell
# The original test used a disposable mock password for a nonexistent account.
net use \\127.0.0.1\IPC$ /user:.\SOC-Lab-Invalid *
# Enter any disposable dummy password at the prompt; error 1326 is expected.
```

**Verify the Windows event:**

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

The reusable test commands are in [`scripts/02-failed-login-test.ps1`](scripts/02-failed-login-test.ps1). The reusable script prompts for the dummy password rather than storing it in source control.

**Observed evidence (November 7, 2026, 09:20:36 Türkiye time):**

| Field | Observed value |
|---|---|
| Endpoint | `Windows10-SOC` (`DESKTOP-BJLFGCS`) |
| Event ID | `4625` — failed logon |
| Account | `SOC-Lab-Invalid` (nonexistent test account) |
| Logon type | `3` — network logon |
| Source address | `127.0.0.1` — localhost |
| Authentication | NTLM / `NtLmSsp` |
| Status / substatus | `0xC000006D` / `0xC0000064` (unknown username) |
| Wazuh rule | `60122` — Logon Failure - Unknown user or bad password |
| Wazuh level | `5` |
| Wazuh event timestamp | `2026-11-07T06:20:37.896Z` |

**Wazuh Threat Hunting filter:**

```text
data.win.system.eventID:4625 AND agent.id:001
```

![Wazuh authentication-failure event and rule details](screenshots/04_wazuh_4625_rule_part2.png)

![Windows Security Event ID 4625 after a controlled failed login](screenshots/06_windows_failed_login_event_part1.png)

**SOC finding:** Windows recorded the failed network logon and Wazuh generated a matching indexed alert. **Disposition:** benign true positive; one deliberate localhost test is **not** evidence of brute force, remote compromise, or malicious activity.

**Detection-quality observation:** The default Wazuh alert mapped this event to MITRE ATT&CK `T1531` (*Account Access Removal*). That mapping does not fit the observed failed-login event. A single failure does not independently justify mapping it to brute force (`T1110`) either.

[Full failed-authentication investigation](detection-scenarios/02-failed-windows-authentication.md)


### Scenario 03 — RDP brute-force correlation (TechBiz SOC assignment)

**Objective:** Detect multiple unsuccessful Windows logons from the same source IP, using a custom multi-event Wazuh correlation rule instead of treating each failed password as a separate incident.

**Verified result (November 21, 2026):** Custom Wazuh **rule `100104`**, **Level 10**, **five correlated failures**, source `192.168.224.129`, target agent `Windows10-SOC`, ATT&CK **T1110**. The exported alert includes four prior Windows 4625 events and a fifth triggering event over approximately 8.4 seconds.

**SOC disposition:** Correctly detected an authorized, benign password-guessing test sequence. **No successful authentication or compromise was shown.** A Hydra attempt at 20:52 reported FreeRDP connection errors and must not be misattributed to the subsequent 20:56 alert.

**Visual evidence from the live Wazuh dashboard:**

| Baseline failed-logon alerts | Custom Level 10 correlation alert |
|---|---|
| ![Six Wazuh 60122 alerts for failed authentication on Windows10-SOC](screenshots/08_wazuh_60122_failed_authentication.png) | ![Rule 100104 triggered at Level 10 on Windows10-SOC](screenshots/09_wazuh_100104_level10_alert.png) |

![Wazuh Rules Manager listing custom rule 100104 with Level 10](screenshots/10_wazuh_rules_manager_100104.png)

*The Rules Manager screenshot confirms the rule entry and severity; the separate XML file documents the configured correlation conditions. The full rule body is not shown in that screenshot.*

[Read the full Scenario 03 case study](detection-scenarios/03-rdp-brute-force-correlation.md) · [Custom detection rule](configurations/rdp-bruteforce-rule-100104.xml) · [Sanitized alert evidence](evidence/03-bruteforce-alert-excerpt.json)

## Investigation methodology

1. **Define a test hypothesis:** what event should appear and where?
2. **Generate authorized activity** on a lab endpoint; capture the command and local timestamp.
3. **Validate endpoint telemetry** in Windows before assuming the SIEM received it.
4. **Correlate in Wazuh:** compare event ID, rule ID, timestamp, account, source address, and severity.
5. **Triage and classify** the alert using observed evidence rather than a default rule description alone.
6. **Document outcomes and gaps** so a reviewer can reproduce the scenario and understand its limits.

## Repository contents

```text
Home_SOC_Wazuh_Portfolio/
├── README.md
├── architecture/
│   └── diagram.mmd
├── configurations/
│   ├── fim-config.xml                  # excerpt, not full agent configuration
│   ├── sysmon-eventchannel.xml         # Sysmon event-channel excerpt
│   └── rdp-bruteforce-rule-100104.xml  # verified custom rule
├── scripts/
│   ├── 01-fim-test.ps1                  # Scenario 01
│   ├── 02-failed-login-test.ps1         # Scenario 02
│   ├── 03-sysmon-process-test.ps1       # planned Wazuh process-alert verification
│   └── 03-hydra-rdp-bruteforce-lab.sh   # fixed-target, authorized repro only
├── detection-scenarios/
│   ├── 01-file-integrity-monitoring.md
│   ├── 02-failed-windows-authentication.md
│   └── 03-rdp-brute-force-correlation.md     # verified Level 10 custom correlation alert
├── evidence/
│   ├── 03-bruteforce-alert-excerpt.json # curated extract of real alert
│   └── 03-screenshot-checklist.md     # evidence audit and remaining gaps
├── runbooks/
│   └── 03-sysmon-process-monitoring.md # older runbook (Sysmon alert still pending)
└── screenshots/
    ├── 01_fim_recent_events.png
    ├── 02_threat_hunting_windows_events.png
    ├── 03_wazuh_4625_document_part1.png
    ├── 04_wazuh_4625_rule_part2.png
    ├── 05_wazuh_4625_document_part3.png
    ├── 06_windows_failed_login_event_part1.png
    ├── 07_windows_failed_login_event_part2.png
    ├── 08_wazuh_60122_failed_authentication.png
    ├── 09_wazuh_100104_level10_alert.png
    ├── 10_wazuh_rules_manager_100104.png
    └── evidence_manifest.csv
```

## Next milestones

- [x] Record Windows 11 host **Sysmon Event ID 1** locally after benign process execution.
- [x] Configure the Windows 11 Wazuh agent to initialize the **Sysmon Operational event channel**.
- [x] Build and verify custom **rule 100104**, correlating five same-source Windows login failures into a Level 10 alert.
- [x] Document a third investigation with an evidence-based detection timeline and SOC disposition.
- [ ] Verify a **Sysmon-specific event and a custom rule alert in Wazuh** end to end.
- [x] Add screenshots of baseline failures, the Level 10 detection, and the rule-manager listing to Scenario 03.

[Sysmon integration runbook](runbooks/03-sysmon-process-monitoring.md)

## Evidence, limitations, and responsible use

- All screenshots and findings come from the author's own test environment; there are no claims of enterprise production experience.
- IP addresses are private/local addresses. Review screenshots for hostnames, usernames, secrets, and other unwanted details before public release.
- Tests used **disposable dummy passwords and a nonexistent account**. No real credentials are required to reproduce them.
- The recorded 20:52 Hydra retry had FreeRDP connection errors; the separate Wazuh alert at 20:56 confirms a later correlated failure burst but does not identify the specific CLI invocation that produced it.
- Wazuh alert visibility depends on rule severity and indexing; a Windows event existing locally does not automatically mean it is indexed as a Wazuh alert.
- **Do not** execute these tests against systems you do not own or have explicit permission to assess.

## References

- [Wazuh documentation](https://documentation.wazuh.com/current/)
- [Wazuh File Integrity Monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [Microsoft Sysmon (Sysinternals)](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Microsoft Windows Event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Wazuh — Brute-force attack proof of concept](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html)
- [Wazuh — Rules XML syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [MITRE ATT&CK — Brute Force T1110](https://attack.mitre.org/techniques/T1110/)

---

**Focus:** SOC monitoring · alert triage · endpoint security · SIEM detection validation · incident investigation · Windows security logs · PowerShell automation
