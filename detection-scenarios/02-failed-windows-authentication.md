# Detection Scenario 02 — Failed Windows NTLM Authentication

**Status:** Completed and verified on November 7, 2026.

## Objective
Test Windows failed-logon auditing and verify collection, correlation, and classification in Wazuh.

## Environment and scope
- Authorized Windows 10 VM: `Windows10-SOC` / `DESKTOP-BJLFGCS`.
- Agent ID: `001`.
- Security auditing: **Logon — Success and Failure** enabled.
- Test account: nonexistent `SOC-Lab-Invalid`.
- Source: `127.0.0.1` (localhost), not an external source.

## Reproducible test

In an Administrator PowerShell session on the lab Windows VM:

```powershell
net use \\127.0.0.1\IPC$ /user:.\SOC-Lab-Invalid TestPassword123!
```

The command returned `System error 1326` (invalid username or password). The value above was a **disposable mock password**, not a real credential.

Query the event:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

## Observed event and SIEM alert

| Field | Evidence |
|---|---|
| Local event time | `2026-11-07 09:20:36` (Türkiye time) |
| Windows systemTime UTC | `2026-11-07T06:20:36.9030055Z` |
| Wazuh indexed timestamp UTC | `2026-11-07T06:20:37.896Z` |
| Windows Event ID | `4625` |
| Wazuh rule | `60122` — Logon Failure - Unknown user or bad password |
| Wazuh alert level | `5` |
| Target username | `SOC-Lab-Invalid` |
| Source address | `127.0.0.1` |
| Logon type | `3` — network |
| Authentication package | NTLM (`NtLmSsp`) |
| Status | `0xC000006D` — logon failure |
| Substatus | `0xC0000064` — unknown account |
| EventRecordID | `15230` |
| Wazuh index | `wazuh-alerts-4.x-2026.11.07` |

## Triage and disposition

**Finding:** Wazuh detected and indexed a real Windows audit failure generated intentionally with a nonexistent local account.

**Disposition:** **Benign true positive**. The event is real and the detection correct, but the lab operator intentionally initiated it. No evidence of a brute-force campaign or compromise arises from this single event.

**Important mapping-quality observation:** Wazuh rule `60122` listed MITRE ATT&CK `T1531` (Account Access Removal). That does not describe the observed event. The record proves a failed authentication attempt; it does not establish account removal, password spraying, or brute force.

## Evidence

- Windows CLI and local event: ![Local Windows event](../screenshots/06_windows_failed_login_event_part1.png)
- Network details: ![Local host and NTLM info](../screenshots/07_windows_failed_login_event_part2.png)
- Wazuh event and rule: ![Wazuh matching rule](../screenshots/04_wazuh_4625_rule_part2.png)
- Index metadata: ![Wazuh event metadata](../screenshots/05_wazuh_4625_document_part3.png)

## Recommended follow-up
1. Validate multiple failed logons and aggregation using a clearly labeled *controlled* sequence against a disposable test account.
2. Correlate with successful logons (Event ID `4624`) to identify suspicious sequences.
3. Track source network address, account name and time; suppress known benign lab test events in production-facing dashboards.
4. Add endpoint process context using Sysmon.
