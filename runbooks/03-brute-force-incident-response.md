# Runbook 03 — Windows Brute-Force Alert Investigation and Response

**Trigger:** Wazuh custom rule **`100104` (Level 10)** or another defensibly correlated pattern of failed logons.  
**Audience:** Tier 1 SOC analyst, with escalation to incident response / identity operations when warranted.  
**Related case:** [Scenario 03 — RDP Brute-Force Correlation](../detection-scenarios/03-rdp-brute-force-correlation.md)  
**ATT&CK:** `T1110` — Brute Force (Credential Access), used as a *detection hypothesis*, not a claim that an account was compromised.  
**Status:** The custom correlation **was verified on 2026-11-21** in an owned lab. Real-world containment and recovery steps below are **proposed playbook actions**, not observed outcomes.

## Trigger logic: what the alert actually means

The lab's custom rule, saved in [`configurations/rdp-bruteforce-rule-100104.xml`](../configurations/rdp-bruteforce-rule-100104.xml), correlates:

```xml
<rule id="100104" level="10" frequency="5" timeframe="60">
  <if_matched_sid>60122</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  <description>TechBiz LAB - Possible brute-force attack: repeated Windows login failures from the same source IP</description>
  <mitre><id>T1110</id></mitre>
</rule>
```

**Interpretation:** Five qualifying Windows failed-logon alerts from the **same source IP on the monitored agent**, within **60 seconds**, produced a Level 10 correlation in this lab. This detection is not guaranteed to distinguish credential abuse from a misconfigured application or authorized test. The exact full event context must be reviewed.

## Priority and immediate safety checks

- Record the new case and preserve the original Wazuh alert, time range and evidence.
- Confirm the affected host's role (ordinary workstation, critical server, domain controller, or administrator jump box).
- If the alert is on a critical account/host, there is suspicious success after failures, or lateral movement indicators are present, **escalate immediately** according to organizational policy.
- Do **not** auto-block an IP, force password resets, or isolate a host without appropriate authorization and consideration of service impact.

## Analyst workflow

### 1. Validate the Level 10 alert

Open **Wazuh → Threat Hunting → Events**; select the affected agent and a time range including the activity. Filter:

```text
rule.id:100104
```

Preserve `rule.id`, `rule.level`, `rule.frequency`, `rule.mitre.id`, `agent.name`, the alert timestamp/timezone, and `data.win.eventdata.ipAddress` / `targetUserName` where available. Confirm the individual Windows event ID (`4625`) and the `previous_output` correlated events; do not assume a count from the dashboard histogram alone.

### 2. Build the authentication timeline

- Extract the original 4625 failures and group them by IP, account and target host.
- Normalize **Windows `systemTime` (UTC)** and dashboard-local timestamps.
- Note the number of *distinct Windows Event Record IDs*, first and last events, and interval; avoid double-counting the same event across Wazuh and Windows views.
- Inspect authentication package and logon type. `Logon Type 3` means **network**; distinguish RDP from other protocols using additional evidence.
- Validate the source IP's ownership and whether the test/change was approved.

For Windows host-side verification (read-only, adjust the time window):

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625,4624,4740
    StartTime = (Get-Date).AddHours(-1)
} -MaxEvents 200 |
  Select-Object TimeCreated, Id, RecordId, Message
```

**Note:** Windows and Wazuh may not display all those events under one Wazuh query; examine the endpoint Security log where needed. Some audit events may not exist or be enabled in every environment.

### 3. Check scope and evidence of compromise

Investigate:

- **Credential success after failures:** relevant `4624` logons, correlated account/source/time, and other session evidence.
- **Account impacts:** any `4740` lockout events; repeated attempts targeting multiple accounts or administrator accounts.
- **Spread:** same source targeting other hosts; same account targeted from other sources; unexpected source network/VPN/geography where grounded.
- **Host changes:** new services, scheduled tasks, suspicious process execution or other alerts *if telemetry exists*.
- **Legitimate explanations:** lab exercise, security scanner, forgotten service password, monitoring probe, or user mistakes.

Do not infer actual password recovery, lateral movement, or a successful intrusion from `4625` failures alone.

### 4. Decide whether to escalate or contain

| Condition | Action |
|---|---|
| Authorized, confirmed lab simulation with no successful login | Classify **benign true positive**; preserve evidence; close after validation |
| Known application repeatedly using stale credentials | Refer to service owner; correct configuration under change control; monitor recurrence |
| Unknown source with repeated failures, no known success | Escalate for investigation; consider rate limiting, RDP/VPN restrictions, MFA and account-policy review |
| Failures followed by suspicious login success, lockout, privilege changes, or multiple impacted hosts | Treat as possible active incident; escalate immediately; coordinate containment through incident commander/owner |
| Weak or incomplete evidence | Mark **undetermined**; gather Windows/identity/network telemetry before asserting outcome |

If authorized by the incident-response lead, potential containment actions include restricting remote access to the affected service, applying a temporary network block at the appropriate boundary, disabling compromised credentials, and isolating a confirmed affected endpoint. Record approvals and time of action. Avoid blocking shared NAT/proxy addresses without understanding collateral impact.

### 5. Evidence preservation and closure

Capture: Wazuh alert ID/export, correlated event record IDs, source IP(s), targeted account(s), affected assets, all timestamps with zones, relevant screenshots, approver/owner confirmation, and response actions. Record what evidence disproves or supports compromise. Document any false-positive tuning recommendations separately from incident actions.

Close only after the disposition and required follow-up are approved. Recommended choices: **malicious true positive**, **benign authorized true positive**, **false positive / detection issue**, or **undetermined**.

## Verified portfolio exercise — November 21, 2026

**Detected:** Five failed NTLM network logons targeting **nonexistent** `SOC-Lab-Invalid` on `Windows10-SOC`. All five came from `192.168.224.129` (`kali`) over ~8.4 seconds; Wazuh emitted `rule.id=100104`, `rule.level=10`, ATT&CK `T1110`. No successful login or system compromise was shown.

| Windows Event Record ID | UTC time | Result |
|---|---|---|
| `21219` | `17:56:01.364` | 4625 / failed |
| `21220` | `17:56:03.491` | 4625 / failed |
| `21221` | `17:56:05.586` | 4625 / failed |
| `21222` | `17:56:07.679` | 4625 / failed |
| `21223` | `17:56:09.787` | 4625 / failed; correlation triggered |

**Analyst disposition:** **Benign true positive** for authorized lab authentication failures. The Wazuh evidence proves correlation, **not** exact attribution to a particular command. A separate recorded Hydra invocation at 20:52 Türkiye time experienced FreeRDP errors; it must not be claimed as proof of the successful 20:56 alert sequence.

**Evidence:** [Curated alert JSON](../evidence/03-bruteforce-alert-excerpt.json) · [Level 10 Wazuh alert screenshot](../screenshots/09_wazuh_100104_level10_alert.png) · [Wazuh Rules Manager screenshot](../screenshots/10_wazuh_rules_manager_100104.png) · [Full case study](../detection-scenarios/03-rdp-brute-force-correlation.md).

## Incident report template

```text
Case ID / case owner / classification:
Detection rule: 100104 (Level 10, five failures / 60s)
Alert received / timezone:
First and last related failed logon / timezone:
Source IP(s) and ownership:
Affected agent(s) / asset criticality:
Target account(s) and privileges:
Count of distinct 4625 events / Record IDs:
Authentication protocol and logon type:
Relevant 4624/4740/corroborating evidence:
Evidence of success or compromise (yes/no/unknown, why):
Approved business context / test authorization:
Assessment and confidence:
Escalation / containment approvals and actions:
Evidence references and outstanding gaps:
Final disposition, owner sign-off, recommendations:
```

## Detection engineering follow-up (not yet verified in this lab)

Test the rule on *authorized synthetic data* with fewer than five failures, a five-event burst, separate source IPs and events outside the 60-second window. Record observed outcomes and tune the rule to minimize noise. `wazuh-logtest` can test matching logic with sample events, but end-to-end agent/indexing behavior must be verified separately. Do not label these extra cases as passed without running them.

## References

- [Wazuh rules XML syntax: correlation](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh: detecting a brute-force attack](https://documentation.wazuh.com/current/proof-of-concept-guide/detect-brute-force-attack.html)
- [MITRE ATT&CK T1110](https://attack.mitre.org/techniques/T1110/)
- [Microsoft Windows Event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
