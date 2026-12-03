# Runbook 02 — Failed Windows Authentication Investigation

**Use case:** Triage a Windows failed sign-in alert and determine whether it is routine, a configuration issue, account enumeration, or part of a broader attack.  
**Audience:** Tier 1 SOC analyst.  
**Related case:** [Scenario 02 — Failed Windows NTLM Authentication](../detection-scenarios/02-failed-windows-authentication.md)  
**Scope:** Windows Security Event ID `4625`; in this lab Wazuh matched `rule.id:60122` (Level 5).  
**Status:** Operational *runbook*. The one-event lab test was verified on **2026-11-07**; the escalation steps below are recommended workflow, not actions already performed.

## Detection context

The sample lab event is from `Windows10-SOC` (`DESKTOP-BJLFGCS`, agent `001`). An intentionally nonexistent local account, `SOC-Lab-Invalid`, was used against `127.0.0.1`. Windows recorded Event `4625` (Logon Type `3`, NTLM, `NtLmSsp`, status `0xC000006D`, substatus `0xC0000064`), and Wazuh generated rule `60122`.

**Important:** A single authentication failure is **not** enough to classify activity as brute force. A default rule's MITRE mapping must be checked against actual observed behavior; the original `60122` lab alert included a questionable `T1531` mapping.

## Investigation procedure

### 1. Open and preserve the alert

- Go to **Wazuh → Threat Hunting → Events** and scope the affected agent and time range.
- Filter:

```text
rule.id:60122
```

- Capture alert ID, rule description/level, host, timestamp/timezone, and fields where present: `data.win.system.eventID`, `data.win.eventdata.targetUserName`, `data.win.eventdata.ipAddress`, `data.win.eventdata.logonType`, `data.win.eventdata.authenticationPackageName`, `data.win.eventdata.status`, `data.win.eventdata.subStatus`, and workstation name.
- Check that the event ID is `4625`. If a field is absent, mark it **unknown** instead of filling in a guessed value.

### 2. Identify who, where, and why

Determine:

- **Target account:** Real user, service account, machine account, disabled account, or unknown username?
- **Origin:** `127.0.0.1` / localhost, private internal IP, a known VPN/bastion, or an unexpected external source? Verify the address rather than trusting a hostname alone.
- **Logon type:** `3` is a network logon; it does **not by itself prove RDP**. Determine the actual service/protocol using available context.
- **Failure reason:** `0xC000006D` indicates failed logon; `0xC0000064` indicates a nonexistent username. Other substatuses require separate interpretation.
- **Time/context:** Mistyped password, stale saved credentials, automation, or a pattern of repeated attempts?

### 3. Verify the Windows audit record

Use the endpoint's Security log, when authorized and accessible. Adjust the window to the incident period:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
    StartTime = (Get-Date).AddHours(-1)
} -MaxEvents 100 |
  Select-Object TimeCreated, Id, RecordId, Message
```

The `Message` may be localized (for example, Turkish in this lab); event ID and structured event fields are more reliable for automated parsing.

### 4. Look for an attack pattern or subsequent success

- Group failed logins by **source IP**, account, target host and time window.
- Check for repeated attempts from one source, attempts across many accounts, or the same account across many hosts.
- Examine nearby Windows **4624** successful logons and **4740** account lockout events when audit data is available. A missing 4624 *alert* in Wazuh is not proof that no Windows 4624 event occurred.
- Compare source addresses with known administrator systems, VPN ranges, change windows, and expected authentication traffic.
- If repeated failures resemble password guessing, switch to [Runbook 03 — Brute-Force Incident Response](03-brute-force-incident-response.md).

### 5. Classify and respond

| Finding | Recommended disposition / action |
|---|---|
| One controlled localhost test with confirmed operator | **Benign true positive**; document evidence and close |
| Isolated typo from confirmed legitimate user | Benign / user error; document and monitor if recurring |
| Persistent failures from known service/application | Investigate stale credentials and misconfiguration; assign system owner |
| Unexplained repetition, many accounts, unknown source | Escalate to potential credential attack; correlate across endpoints |
| Failure burst followed by a successful logon or privileged action | High-priority escalation; verify session/account activity and coordinate containment |
| Insufficient source/account information | **Undetermined**; request additional logs or owner validation |

Do not lock, disable, or reset a real user's account solely because one failed login appears; follow approval and incident response policy.

## Lab example and evidence

**Observed:** 2026-11-07 09:20:36 Türkiye time, `SOC-Lab-Invalid`, localhost `127.0.0.1`, Security `4625`, `rule.id=60122`, level 5. The target username was intentionally invalid. This exercise did not establish an attacker, account compromise, or brute-force campaign.

**Evidence:** [Scenario 02 case](../detection-scenarios/02-failed-windows-authentication.md) · [Windows Event 4625 screenshot](../screenshots/06_windows_failed_login_event_part1.png) · [Wazuh alert screenshot](../screenshots/04_wazuh_4625_rule_part2.png)

## Analyst case-note template

```text
Case ID and owner:
First observed event / timezone:
Wazuh rule and alert ID:
Windows Event ID and Record ID:
Affected host / account:
Source IP / workstation / service (confirmed or unknown):
Logon type / status / substatus:
Number of failures / lookback window:
Related 4624 success, 4740 lockout, or other events:
Business context / owner confirmation:
Initial severity and reason:
Actions / evidence references:
Disposition and escalation decision:
Closure notes and follow-up:
```

## References

- [Microsoft: Security Event 4625](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4625)
- [Microsoft: Security Event 4624](https://learn.microsoft.com/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Security Event 4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740)
