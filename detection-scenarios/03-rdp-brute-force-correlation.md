# Detection Scenario 03 — RDP Brute-Force Correlation with Wazuh + Hydra

**Status:** Verified custom Wazuh alert on **November 21, 2026**  
**Role demonstrated:** SOC Analyst / Detection Engineer  
**Lab classification:** Authorized security test; **benign true positive**  
**Stack:** Wazuh SIEM · Windows Security Event Logs · Kali Linux · Hydra · VMware Workstation · MITRE ATT&CK

## Executive summary

I designed and validated a Wazuh custom correlation rule to identify **repeated Windows authentication failures from the same source IP**. A controlled RDP authentication test against an owned Windows 10 Pro VM produced Windows Security **Event ID 4625** and baseline Wazuh **rule 60122** alerts. A later alert record confirms that custom rule **100104** correlated **five failures** in a short interval and raised a **Level 10** alert mapped to **MITRE ATT&CK T1110 (Brute Force)**.

The observed attempts used a nonexistent test username. The alert correctly identified the failure pattern; **no successful login or account compromise was demonstrated**.

> **Evidence precision:** An earlier, recorded Hydra test produced six Windows 4625 events at 20:13 Türkiye time. A later Hydra invocation at 20:52 encountered FreeRDP connection errors; that failed invocation must **not** be claimed as the source of the verified 20:56 correlation alert. The alert itself contains the triggering Windows event plus four prior events at 20:56. The exact CLI invocation for that later burst was not preserved in the supplied evidence.

## Detection objective

**Hypothesis:** If a Windows endpoint receives five failed authentication events matching Wazuh rule `60122` from the same `win.eventdata.ipAddress` within 60 seconds, then Wazuh should produce a distinct Level 10 correlation alert.

**Detection criterion:** `rule.id = 100104` with `rule.level = 10`, `rule.frequency = 5`, source IP `192.168.224.129`, and ATT&CK technique `T1110`.

**Result:** **Passed**. A matching alert was exported from the Wazuh alerts index.

## Lab architecture

```mermaid
flowchart LR
    K["Kali Linux VM<br/>192.168.224.129<br/>Hydra test client"]
    W["Windows 10 Pro VM<br/>192.168.224.130<br/>Wazuh agent Windows10-SOC / 001"]
    M["Ubuntu Server VM<br/>192.168.224.137<br/>Wazuh Manager + Indexer + Dashboard"]
    K -->|"Authorized RDP authentication tests<br/>TCP 3389"| W
    W -->|"Windows Security 4625<br/>Wazuh agent / TCP 1514"| M
    M -->|"Rule 100104: 5 failures / 60s<br/>same source IP"| A["Level 10 SOC alert"]
```

| Component | Configuration / purpose |
|---|---|
| Attacker / simulation | Kali VM; `192.168.224.129`; Hydra 9.7 output was observed |
| Authorized target | Windows 10 Pro VM; `192.168.224.130` |
| Endpoint agent | `Windows10-SOC`, agent ID `001` |
| Detection stack | Wazuh Manager / Indexer / Dashboard on Ubuntu VM `192.168.224.137` |
| Authentication service | Windows Remote Desktop, TCP `3389` |
| Endpoint telemetry | Windows Security Event ID `4625`, logon type `3`, NTLM |
| Correlation | Parent rule `60122`; custom rule `100104` |

**Safety boundary:** This exercise was restricted to personally managed lab VMs. Never use the Hydra reproduction against third-party hosts or services, and do not bridge vulnerable machines into untrusted networks.

## 1. Initial verification — Single-event detection

A Kali-to-Windows TCP connectivity check showed RDP listening on `192.168.224.130:3389`. A controlled Hydra test with six incorrect passwords and the nonexistent username `SOC-Lab-Invalid` was conducted. Windows recorded six 4625 events at **20:13:18–20:13:28 Türkiye time**, all showing:

- Source: `192.168.224.129` (`kali`)
- Account: `SOC-Lab-Invalid` (intentionally nonexistent)
- Logon type: `3` (network)
- Authentication: `NTLM` / `NtLmSsp`
- Status / substatus: `0xC000006D` / `0xC0000064` (unknown account)

Wazuh displayed individual **rule `60122` (Level 5)** alerts, confirming the path from endpoint Security logs to SIEM alerts. This preliminary test alone does not establish the custom correlation rule; that is documented below.

![Six original Level 5 Wazuh 60122 authentication-failure alerts, 21 Nov 2026 at 20:13](../screenshots/08_wazuh_60122_failed_authentication.png)

*Figure 1 — Wazuh Threat Hunting: six original failed-login alerts (rule 60122, Level 5, Windows10-SOC). These precede the custom-rule correlation and serve as an ingestion baseline.*

## 2. Detection engineering — Custom Wazuh rule

The rule was added using the **Wazuh Dashboard Rules Manager**, saved, and activated on Wazuh Manager. A portable copy is in [`../configurations/rdp-bruteforce-rule-100104.xml`](../configurations/rdp-bruteforce-rule-100104.xml).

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

| Element | Detection function |
|---|---|
| `if_matched_sid: 60122` | Correlate events already matched by Wazuh's Windows failed-logon rule |
| `frequency: 5` | Require a burst of five qualifying events |
| `timeframe: 60` | Look back over a 60-second window |
| `same_field: win.eventdata.ipAddress` | Correlate a common decoded source IP; do not aggregate unrelated sources |
| `level: 10` | Elevate repeated failures above the individual Level 5 login alerts |
| `T1110` | Map the suspicious pattern to ATT&CK Brute Force |

![Wazuh Rules Manager showing installed custom rule 100104 at Level 10](../screenshots/10_wazuh_rules_manager_100104.png)

*Figure 2 — Wazuh Rules Manager confirms an active custom rule entry with ID 100104, matching description, group labels, and Level 10. It displays the rule listing, **not its complete XML body**. The XML above is the configuration used in the exercise and retained as a portable rule excerpt.*

**Portability note:** This is a lab detection rule, not a production-ready policy. Five failures in 60 seconds can cause false positives; a production deployment needs account context, known-source exclusions, baselining, and follow-on login-success correlation. Rule ID `100104` must be unique in any manager to which it is deployed.

## 3. Recorded correlated events and alert

A Wazuh alert exported from `wazuh-alerts-4.x-2026.11.21` confirmed **rule `100104`**, **Level 10**, `frequency = 5`, `firedtimes = 1`, and ATT&CK **T1110 / Credential Access**.

![One Wazuh Threat Hunting result for custom rule 100104, Level 10, on Windows10-SOC](../screenshots/09_wazuh_100104_level10_alert.png)

*Figure 3 — Wazuh Threat Hunting: the custom rule produced one Level 10 alert at 20:56:09 Türkiye time on November 21, 2026. The screen shows the rule ID, description, endpoint, and severity. The exported JSON below substantiates the five-event timeline.*

The alert's `previous_output` contains **four prior** Windows 4625 event objects; its `full_log` is the **fifth** event. All five share the same target account and source IP. Times below come from the Windows event `systemTime` values, which are UTC.

| EventRecordID | UTC event time | Source IP | Result |
|---|---|---|---|
| `21219` | `17:56:01.364` | `192.168.224.129` | Failed logon (4625) |
| `21220` | `17:56:03.491` | `192.168.224.129` | Failed logon (4625) |
| `21221` | `17:56:05.586` | `192.168.224.129` | Failed logon (4625) |
| `21222` | `17:56:07.679` | `192.168.224.129` | Failed logon (4625) |
| `21223` | `17:56:09.787` | `192.168.224.129` | Fifth event; correlation triggered |

The event timestamps span approximately **8.4 seconds**. Wazuh's alert timestamp was `2026-11-21T17:56:09.650+0000` (20:56:09 Türkiye time). The small offset between the SIEM timestamp and the Windows event timestamp should not be interpreted as precise subsecond causal ordering across systems.

**Fields independently visible in the exported alert:**

```text
agent.name                    Windows10-SOC
agent.id                      001
rule.id                       100104
rule.level                    10
rule.frequency                5
rule.firedtimes               1
data.win.system.eventID       4625
data.win.eventdata.ipAddress  192.168.224.129
data.win.eventdata.targetUserName  SOC-Lab-Invalid
data.win.eventdata.logonType  3
data.win.eventdata.subStatus  0xc0000064
rule.mitre.id                 T1110
```

See the [curated JSON alert excerpt](../evidence/03-bruteforce-alert-excerpt.json), extracted from the actual Wazuh alert. This is **not** a fabricated simulator result or the complete original raw log; verbose Windows messages and unrelated metadata were deliberately removed.

**Wazuh dashboard search:**

```text
rule.id:100104
```

Set the time range to include **November 21, 2026, 20:56 Türkiye time** and optionally filter to `Windows10-SOC`.

## 4. Reproduce in a permitted lab

Prerequisites: Wazuh manager running with the custom rule installed; Windows 10 Pro VM with RDP enabled and Wazuh Security event collection; Kali VM can connect to target TCP 3389. Confirm audit policy records failed logons. Use a disposable **nonexistent** account rather than an actual user's credentials.

A fixed-target, rate-limited demonstration script is available in [`../scripts/03-hydra-rdp-bruteforce-lab.sh`](../scripts/03-hydra-rdp-bruteforce-lab.sh). Run it only in this isolated lab:

```bash
bash scripts/03-hydra-rdp-bruteforce-lab.sh --i-own-this-lab
```

Alternatively, the Hydra command used in the exercise was:

```bash
hydra -l SOC-Lab-Invalid -P ~/techbiz-rdp-test.txt -t 1 -V rdp://192.168.224.130
```

The referenced wordlist contained six dummy passwords and no real credentials. Hydra's RDP support can produce FreeRDP connection errors; **TCP 3389 being open does not guarantee a full RDP authentication attempt was logged**. Check Windows Event ID 4625 after every run before inferring SIEM coverage. The recorded **20:52** Hydra command failed after multiple FreeRDP connection errors and should be reported as a troubleshooting observation, not as proof of a complete six-attempt test.

Windows verification:

```powershell
Get-WinEvent -FilterHashtable @{
  LogName='Security'; ID=4625; StartTime=(Get-Date).AddMinutes(-15)
} -MaxEvents 30 | Where-Object { $_.Message -match '192\.168\.224\.129' } |
  Select-Object TimeCreated, Id
```

Manager validation (after saving rule):

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl is-active wazuh-manager
```

Note: Correlation requires **new incoming events** after the rule is activated. Previously indexed failures are not retroactively reprocessed by the new rule.

## 5. SOC investigation and disposition

**Alert:** `100104` / Level 10 / `TechBiz LAB - Possible brute-force attack`.

**Evidence-supported finding:** Five failed NTLM network authentication events from a single Kali lab source were correlated within approximately 8.4 seconds. All attempts targeted the intentionally nonexistent `SOC-Lab-Invalid` account. The decoded `win.eventdata.ipAddress` supported same-source aggregation, and Wazuh generated the intended higher-severity alert.

**Analyst classification:** **True positive for the detection condition, benign/authorized test activity.** The observed failure burst is consistent with password guessing; the record does **not** show a successful login, credential recovery, lateral movement, or compromise. It does not prove that the unrecorded 20:56 invocation was Hydra rather than another tool: the successful correlation is proven from Windows and Wazuh telemetry, while exact tool attribution for that burst is a documentation gap.

**Recommended next steps in a production SOC:** identify asset owner and known testing activity; search for related 4624 successful logons, 4740 account lockouts, and additional failed logons across affected accounts and hosts; verify source-IP ownership; investigate suspicious patterns or escalate based on business context. No automatic blocking was configured for this lab.

## 6. Limitations and lessons learned

1. A single Event 4625 is not a brute-force finding; a burst with common source context is stronger evidence.
2. Wazuh rule `60122` verifies collection of each failure; custom `100104` demonstrates **multi-event correlation**.
3. Six test passwords do not guarantee six recorded events, especially when Hydra's RDP/FreeRDP module reports connection failures.
4. Reproducibility requires timestamps, source IP, rule configuration, endpoint audit records, and the SIEM alert — not merely a screenshot of the attack tool.
5. The controlled test uses an invalid username, so real account compromise and account lockout behavior were not tested.
6. The lab's `60s` threshold was designed for an educational demo; its production false-positive rate has not been measured.
7. The host uses an older Windows 10 VM strictly as a lab target; do not treat it as a recommended production platform.

## Evidence inventory

- [Curated alert excerpt](../evidence/03-bruteforce-alert-excerpt.json) — **verified**: custom rule `100104`, severity 10, MITRE mapping, five source-correlated records.
- [Rule XML](../configurations/rdp-bruteforce-rule-100104.xml) — portable detection definition matching the rule tested.
- [Baseline 60122 screenshot](../screenshots/08_wazuh_60122_failed_authentication.png) — six Level 5 alerts at 20:13 on November 21.
- [Custom 100104 screenshot](../screenshots/09_wazuh_100104_level10_alert.png) — one Level 10 alert at 20:56 on November 21.
- [Rules Manager screenshot](../screenshots/10_wazuh_rules_manager_100104.png) — confirms the custom rule exists with Level 10 and matching description.
- [Screenshot evidence audit](../evidence/03-screenshot-checklist.md) — captured and outstanding evidence, including missing full XML editor screenshot and corresponding Hydra terminal proof.
- Original Wazuh export used to create the excerpt is retained outside this public case package; the curated JSON deliberately avoids including verbose Turkish event messages or unrelated host metadata.

## References

- [Wazuh — Detecting a brute-force attack (proof-of-concept)](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html)
- [Wazuh — Rules XML syntax (frequency, timeframe, if_matched_sid, same_field)](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh — Custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Microsoft — Windows Security Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [MITRE ATT&CK — T1110 Brute Force](https://attack.mitre.org/techniques/T1110/)

---

**Portfolio takeaway:** Built and validated an IP-correlated Wazuh brute-force detection rule, investigated five Windows failed-logon events, and documented limitations and defensive next steps using reproducible, ethically scoped lab evidence.
