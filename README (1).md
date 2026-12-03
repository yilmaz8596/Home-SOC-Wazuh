# Home SOC & Security Monitoring Lab | Wazuh SIEM

**Hands-on SOC monitoring, detection engineering, and incident triage using Wazuh, Windows, Kali Linux, and VMware Workstation.**

This portfolio documents a self-managed Security Operations Center (SOC) lab built to investigate endpoint events, correlate Windows authentication failures, and validate custom detection rules. Each completed scenario links to observed evidence, reproduction steps, and an analyst disposition. Separate runbooks describe how an analyst would investigate similar alerts in practice.

> **Current status — December 2026:** **3 detection scenarios completed and evidence-verified.** A fourth scenario (Sysmon-to-Wazuh process detection) is **in progress**. Windows 11 Sysmon **Event ID 1 was observed locally**, and the Wazuh agent initialized the Sysmon Operational event channel, but a **Sysmon-specific Wazuh alert has not yet been verified**.
>
> **Lab scope:** All authentication and attack-simulation tests were performed against personally managed lab virtual machines. The Windows 11 physical host was used for passive monitoring and harmless process tests only. These are controlled exercises, **not production incidents or claims of an actual compromise**.

## Project highlights

- Built a Wazuh deployment with **Manager, Indexer, and Dashboard on Ubuntu Server** and monitored Windows endpoints with Wazuh agents.
- Verified real-time **file integrity monitoring**: creation, modification, and deletion of a test file triggered Wazuh rules **554, 550, and 553**.
- Confirmed **Windows Security Event ID 4625** ingestion and individual authentication alerts via Wazuh rule **60122** (Level 5).
- Authored and validated **custom Wazuh correlation rule 100104**: **5 failed logons from the same source IP within 60 seconds** triggered a **Level 10 alert**, mapped to **MITRE ATT&CK T1110 — Brute Force**.
- Investigated the underlying Windows events and recorded timelines, source IP, logon type, failure reason, detection limitations, and SOC conclusions.
- Published **four analyst runbooks** covering FIM, failed authentication, brute-force response, and planned Sysmon investigation.
- Distinguished **observed detection evidence** from **recommended investigation/response procedures** and flagged an inaccurate ATT&CK mapping in a built-in alert.

## Technology stack

| Area | Tools / components |
|---|---|
| SIEM and detection | Wazuh Manager, Indexer, Dashboard, Wazuh agents, custom XML rules |
| Monitored endpoint | Windows 10 Pro VM (`Windows10-SOC`, agent `001`) |
| Additional endpoint | Windows 11 Pro host (`Windows11-Host`), Sysmon process telemetry |
| Attacker/test host | Kali Linux VM, Hydra (controlled RDP authentication testing) |
| Infrastructure | Ubuntu Server VM, VMware Workstation, private VMware NAT lab network |
| Evidence and analysis | Windows Event Viewer / PowerShell, Wazuh Threat Hunting, JSON alert exports, MITRE ATT&CK |

## Lab architecture

```mermaid
flowchart LR
    K["Kali Linux VM<br/>192.168.224.129<br/>Authorized Hydra tests"]
    W["Windows 10 Pro VM<br/>192.168.224.130<br/>Windows10-SOC / Wazuh Agent"]
    M["Ubuntu Server VM<br/>192.168.224.137<br/>Wazuh Manager + Indexer + Dashboard"]
    H["Windows 11 Physical Host<br/>Windows11-Host<br/>Sysmon + Wazuh Agent"]

    K -->|"Controlled RDP login attempts<br/>TCP 3389"| W
    W -->|"Windows events / Wazuh agent<br/>TCP 1514"| M
    H -->|"Endpoint logs / Wazuh agent<br/>TCP 1514"| M
    M -->|"Correlation rule 100104"| A["Level 10 alert<br/>MITRE T1110"]
```

These private addresses are values from the documented test environment and may change between VM sessions. Connectivity over a VMware NAT virtual network **does not by itself guarantee isolation** from every reachable network. Restrict vulnerable targets and authentication testing to an appropriately isolated, authorized lab; do not expose RDP through internet port forwarding.

A standalone diagram is available at [`architecture/diagram.mmd`](architecture/diagram.mmd). It depicts the original Kali–Windows 10–Wazuh test path.

## Detection coverage at a glance

| Scenario | Objective | Verified event / rule | Status | Details |
|---|---|---|---|---|
| **01 — File Integrity Monitoring** | Detect file creation, modification, deletion | Wazuh **554 / 550 / 553** | ✅ Verified, Nov 7, 2026 | [Investigation](detection-scenarios/01-file-integrity-monitoring.md) |
| **02 — Failed Windows Authentication** | Detect an unsuccessful NTLM network logon | Windows **4625**, Wazuh **60122** (Level 5) | ✅ Verified, Nov 7, 2026 | [Investigation](detection-scenarios/02-failed-windows-authentication.md) |
| **03 — RDP Brute-Force Correlation** | Correlate same-source failed logons | Custom rule **100104** (Level 10), **T1110** | ✅ Verified, Nov 21, 2026 | [Case study](detection-scenarios/03-rdp-brute-force-correlation.md) |
| **04 — Sysmon Process Monitoring** | Forward and detect selected process events | Windows 11 Sysmon **Event ID 1** confirmed locally; Wazuh channel initialized | ⏳ SIEM alert pending | [Runbook](runbooks/04-sysmon-process-monitoring.md) |

---

## Scenario 01 — Real-time File Integrity Monitoring

**Objective:** Confirm that Wazuh detects file-system changes in an explicitly monitored Windows test directory.

**Agent configuration excerpt** (inside the existing Windows agent `<syscheck>` block):

```xml
<directories check_all="yes" realtime="yes">C:\SOC-Lab</directories>
```

A benign test file, `C:\SOC-Lab\test.txt`, was created, modified, and deleted. The resulting alerts were recorded on **November 7, 2026**:

| Local time (Türkiye) | Action | Wazuh rule | Level |
|---|---|---|---|
| 08:34:42 | File added | `554` | 5 |
| 08:35:20 | File modified | `550` | 7 |
| 08:35:54 | File deleted | `553` | 7 |

![Wazuh FIM alerts showing file creation, modification, and deletion](screenshots/01_fim_recent_events.png)

**Analyst disposition:** **Benign true positive** — all three file changes were generated as part of an authorized test. The results establish detection **for the configured directory**, not universal file-system visibility or attribution of the process responsible.

**Files:** [Full investigation](detection-scenarios/01-file-integrity-monitoring.md) · [FIM configuration](configurations/fim-config.xml) · [Test script](scripts/01-fim-test.ps1) · [FIM triage runbook](runbooks/01-file-integrity-alert-triage.md)

## Scenario 02 — Windows Failed Authentication

**Objective:** Validate Windows logon auditing, event forwarding, Wazuh rule matching, and interpretation of an individual authentication failure.

A controlled invalid local-account login attempt from the **Windows 10 VM itself** produced the following evidence:

| Field | Verified result |
|---|---|
| Event date/time (Türkiye) | November 7, 2026, **09:20:36** |
| Windows Security Event | **4625** — An account failed to log on |
| Wazuh rule / level | **60122 / 5** — Unknown user or bad password |
| Test account | `SOC-Lab-Invalid` (nonexistent) |
| Source address | `127.0.0.1` (localhost) |
| Logon type | `3` (network) |
| Authentication | NTLM / `NtLmSsp` |
| Status / substatus | `0xC000006D` / `0xC0000064` |

![Wazuh rule 60122 authentication failure event](screenshots/04_wazuh_4625_rule_part2.png)

![Windows Security event 4625 on the test endpoint](screenshots/06_windows_failed_login_event_part1.png)

**Analyst disposition:** **Benign true positive** — the attempted login was deliberate. One 4625 event alone does **not** establish a brute-force attack, lateral movement, or compromise. The default rule's observed `T1531` ATT&CK mapping was not appropriate to this single failed authentication event.

**Files:** [Full investigation](detection-scenarios/02-failed-windows-authentication.md) · [Reproduction script](scripts/02-failed-login-test.ps1) · [Failed-login triage runbook](runbooks/02-failed-login-investigation.md)

## Scenario 03 — RDP Brute-Force Detection Engineering with Hydra

**Objective:** Detect multiple related failed authentications from one source within a defined period, instead of treating each failed password as a separate incident.

The test environment used Kali (`192.168.224.129`) to generate controlled login attempts against the Windows 10 VM (`192.168.224.130`), with Wazuh monitoring Windows Security Event **4625**.

### Custom correlation rule

The following rule was created using the Wazuh Dashboard's rules editor and stored as a reusable configuration excerpt:

```xml
<group name="windows,authentication_failed,brute_force,">
  <rule id="100104" level="10" frequency="5" timeframe="60">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>TechBiz LAB - Possible brute-force attack: repeated Windows login failures from the same source IP</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

| Parameter | Detection behavior |
|---|---|
| `if_matched_sid` | Correlates earlier Windows authentication-failure rule **60122** matches |
| `frequency="5"` | Five qualifying failures |
| `timeframe="60"` | Within a 60-second window |
| `same_field` | Same decoded `win.eventdata.ipAddress` on the monitored agent |
| `level="10"` | Higher-priority correlation alert |
| MITRE mapping | **T1110 — Brute Force** / Credential Access |

### Verified results

On **November 21, 2026**, the exported Wazuh alert showed **rule `100104`**, **Level 10**, and **five correlated Event ID 4625 records** from `192.168.224.129` to `Windows10-SOC`. The underlying events spanned approximately **8.4 seconds**, using the nonexistent test account `SOC-Lab-Invalid`.

| Baseline — individual authentication failures | Correlation — custom Level 10 alert |
|---|---|
| ![Six baseline 60122 failed-logon alerts](screenshots/08_wazuh_60122_failed_authentication.png) | ![Custom Wazuh 100104 Level 10 alert](screenshots/09_wazuh_100104_level10_alert.png) |

![Wazuh Rules Manager showing custom rule 100104](screenshots/10_wazuh_rules_manager_100104.png)

**Evidence caveat:** Six earlier failures were documented at **20:13**. A recorded Hydra retry at **20:52** encountered FreeRDP connection errors; it is **not evidence of the successful 20:56 detection**. The exported alert itself proves the later five-event correlation at **20:56:09 Türkiye time**, but the exact command that generated those five later events was not retained.

**Analyst disposition:** **True positive for the configured failure-correlation condition; benign authorized activity**. The record does not demonstrate a successful login, recovered credential, or compromised host. The five-in-60-second threshold is a **lab rule**, not a production-tuned policy.

**Files:** [Full case study and event timeline](detection-scenarios/03-rdp-brute-force-correlation.md) · [Rule 100104 XML](configurations/rdp-bruteforce-rule-100104.xml) · [Sanitized alert JSON](evidence/03-bruteforce-alert-excerpt.json) · [Controlled test script](scripts/03-hydra-rdp-bruteforce-lab.sh) · [Incident response runbook](runbooks/03-brute-force-incident-response.md)

## Scenario 04 — Sysmon Process Monitoring (in progress)

**Status:** **Partial verification only.** On the Windows 11 **physical host**, Sysmon recorded **Event ID 1** for a benign Notepad process launched from PowerShell. The Windows 11 Wazuh agent (`Windows11-Host`) successfully enrolled and connected to the Ubuntu manager. After correcting extra whitespace in the event-channel name, its log reported:

```text
Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'.
Connected to the server ([192.168.224.137]:1514/tcp).
```

The earlier `EvtSubscribe()` **15007** error was attributable to spaces in the channel name, and did not recur in the shown corrected startup log. These findings establish **local Sysmon telemetry and collection-channel initialization**, **not** a verified Sysmon-specific alert in the Wazuh alerts index.

**Next verification:** Configure a narrowly scoped custom rule for a benign Sysmon Event ID 1 process, validate the ruleset, generate a fresh process event, and capture the resulting Wazuh alert without running intrusive simulations on the physical host.

**Files:** [Sysmon monitoring runbook](runbooks/04-sysmon-process-monitoring.md) · [Event-channel configuration](configurations/sysmon-eventchannel.xml) · [Process test script](scripts/03-sysmon-process-test.ps1)

---

## SOC Analyst runbooks

Detection scenarios document **what was tested and observed**. Runbooks document **what a SOC analyst should do** when a similar alert arrives. The recommended response steps below are **guidance**, not claims of real-world incident-response activity.

| Runbook | Scope | Related scenario |
|---|---|---|
| [01 — FIM Alert Triage](runbooks/01-file-integrity-alert-triage.md) | Validate file changes, assess hashes and approval, decide escalation | [01](detection-scenarios/01-file-integrity-monitoring.md) |
| [02 — Failed Login Investigation](runbooks/02-failed-login-investigation.md) | Investigate Event 4625, source identity, account and logon context | [02](detection-scenarios/02-failed-windows-authentication.md) |
| [03 — Brute-Force Incident Response](runbooks/03-brute-force-incident-response.md) | Investigate rule 100104, correlate timeline, evaluate compromise and containment | [03](detection-scenarios/03-rdp-brute-force-correlation.md) |
| [04 — Sysmon Process Monitoring](runbooks/04-sysmon-process-monitoring.md) | Process telemetry collection and planned detection validation | 04 (in progress) |

[Browse the runbooks index](runbooks/README.md).

## Investigation methodology

1. **State the detection hypothesis** and identify which event and alert should appear.
2. **Generate only authorized activity** on a test endpoint; record the time and exact scope.
3. **Validate endpoint telemetry** before assuming Wazuh received an event.
4. **Correlate in the SIEM:** event ID, rule ID, agent, timestamps/timezone, account, source IP, and severity.
5. **Triage the detection:** assess authorization, affected asset, repeated behavior, related success events, and quality of ATT&CK mapping.
6. **Record a defensible disposition** and evidence. Distinguish what is proven, not observed, and merely recommended.

### Example dashboard searches

```text
rule.id:(550 OR 553 OR 554)
rule.id:60122
rule.id:100104
```

Set an appropriate date/time range and agent filter; some event types may not appear in `wazuh-alerts-*` until an alert-generating rule matches.

## Repository layout

```text
Home-SOC-Wazuh/
├── README.md
├── architecture/
│   └── diagram.mmd
├── configurations/
│   ├── fim-config.xml
│   ├── rdp-bruteforce-rule-100104.xml
│   └── sysmon-eventchannel.xml
├── detection-scenarios/
│   ├── 01-file-integrity-monitoring.md
│   ├── 02-failed-windows-authentication.md
│   └── 03-rdp-brute-force-correlation.md
├── evidence/
│   ├── 03-bruteforce-alert-excerpt.json
│   └── 03-screenshot-checklist.md
├── runbooks/
│   ├── README.md
│   ├── 01-file-integrity-alert-triage.md
│   ├── 02-failed-login-investigation.md
│   ├── 03-brute-force-incident-response.md
│   └── 04-sysmon-process-monitoring.md
├── scripts/
│   ├── 01-fim-test.ps1
│   ├── 02-failed-login-test.ps1
│   ├── 03-hydra-rdp-bruteforce-lab.sh
│   └── 03-sysmon-process-test.ps1
└── screenshots/
    ├── 01_fim_recent_events.png
    ├── 04_wazuh_4625_rule_part2.png
    ├── 06_windows_failed_login_event_part1.png
    ├── 08_wazuh_60122_failed_authentication.png
    ├── 09_wazuh_100104_level10_alert.png
    └── 10_wazuh_rules_manager_100104.png
```

The screenshots folder contains additional supporting images from Scenarios 01–02. The tree above shows the principal files rather than every image.

## Reproduction and safety notes

- Use only systems you own or have explicit permission to test; the included Hydra script uses a **fixed lab IP and a nonexistent username**.
- Do not store real passwords, tokens, agent keys, private certificates, or sensitive endpoint data in the repository.
- Use the test scripts in an isolated virtual lab, not against production services or the physical Windows host.
- Check for **Windows Security 4625** records before assuming an RDP/FreeRDP connection attempt reached authentication.
- For Windows 10, use the unsupported OS only as a suitably isolated educational test target; do not expose RDP to the public internet.
- Some Wazuh rules are **level 0**; local Windows/Sysmon events do not automatically imply searchable Wazuh alerts.
- Do not activate automatic blocking or destructive response solely from the five-in-60-second educational threshold.
- Screenshots and alert excerpts may contain hostnames, usernames, and private IPs; review before sharing publicly.

## Next milestones

- [x] Verify File Integrity Monitoring alerts for create/modify/delete operations.
- [x] Verify Windows Event 4625 / Wazuh 60122 failed-authentication detection.
- [x] Write and test a same-source brute-force correlation rule (`100104`, Level 10, T1110).
- [x] Publish evidence, investigation reports, and analyst runbooks for completed scenarios.
- [x] Verify Sysmon Event ID 1 locally on Windows 11 host and initialize its Wazuh event channel.
- [ ] Verify an end-to-end, **Sysmon-specific Wazuh alert** for Scenario 04.
- [ ] Optional: test rule `100104` against non-triggering cases (below threshold / multiple IPs) and document tuning results.
- [ ] Optional: add a compact alert summary dashboard and screenshot evidence.

## References

- [Wazuh documentation](https://documentation.wazuh.com/current/)
- [Wazuh File Integrity Monitoring](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/index.html)
- [Wazuh — Brute-force attack proof of concept](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html)
- [Wazuh custom rule syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Microsoft — Windows Security Event 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [MITRE ATT&CK T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/)

---

**Portfolio focus:** SOC alert triage · Wazuh SIEM · Windows event analysis · detection engineering · incident response workflows · MITRE ATT&CK · endpoint monitoring · security lab documentation.
