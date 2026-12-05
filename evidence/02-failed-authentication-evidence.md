# Scenario 02 — Failed Windows Authentication: Evidence Record

**Evidence status:** Existing lab detection verified on **November 7, 2026**. This is a **curated evidence record**, not an original Wazuh alert export. Fields below are transcribed from the repository's existing [Scenario 02 investigation](../detection-scenarios/02-failed-windows-authentication.md).

## Scope and method

- **Endpoint:** Windows 10 Pro VM `Windows10-SOC` (`DESKTOP-BJLFGCS`), Wazuh agent `001`.
- **Test origin:** `127.0.0.1` (**localhost**), on the target VM itself; **not** the Kali-to-Windows RDP test performed in Scenario 03.
- **Username:** `SOC-Lab-Invalid` — deliberately nonexistent account.
- **Action:** A controlled attempt to authenticate to the local IPC$ network share using a disposable test password.
- **Date and timezone:** November 7, 2026, 09:20:36, Türkiye time (UTC+03:00).

## Verified event and alert fields

| Field | Recorded value |
|---|---|
| Windows Security Event ID | `4625` — failed logon |
| Wazuh rule | `60122` — Logon Failure - Unknown user or bad password |
| Wazuh severity | Level `5` |
| Source IP | `127.0.0.1` |
| Logon type | `3` — network |
| Authentication package | `NTLM` (`NtLmSsp`) |
| Status | `0xC000006D` — failed logon |
| Substatus | `0xC0000064` — unknown username |
| Windows EventRecordID | `15230` |
| Windows event time (UTC) | `2026-11-07T06:20:36.9030055Z` |
| Wazuh alert time (UTC) | `2026-11-07T06:20:37.896Z` |
| Wazuh index | `wazuh-alerts-4.x-2026.11.07` |

**Detection result:** The operating system logged a failed NTLM network authentication, and Wazuh matched it using rule `60122`.

## Original screenshot evidence

### Wazuh event and rule metadata

![Wazuh failed authentication rule information](../screenshots/04_wazuh_4625_rule_part2.png)

- [Wazuh document part 1](../screenshots/03_wazuh_4625_document_part1.png)
- [Wazuh rule and event details](../screenshots/04_wazuh_4625_rule_part2.png)
- [Wazuh document part 3 / index metadata](../screenshots/05_wazuh_4625_document_part3.png)

### Windows endpoint Security event

![Windows Event ID 4625 and account failure details](../screenshots/06_windows_failed_login_event_part1.png)

- [Windows failed logon details, part 1](../screenshots/06_windows_failed_login_event_part1.png)
- [Windows failed logon details, part 2](../screenshots/07_windows_failed_login_event_part2.png)
- [Wazuh general Windows event view](../screenshots/02_threat_hunting_windows_events.png)

### Reproduction and context

- [Scenario 02 investigation](../detection-scenarios/02-failed-windows-authentication.md)
- [Scenario 02 test script](../scripts/02-failed-login-test.ps1)
- [Failed login triage runbook](../runbooks/02-failed-login-investigation.md)

## SOC interpretation

**Disposition:** Authorized **benign true positive**. One deliberately failed network login on localhost is **not** evidence of a brute-force campaign, remote compromise, or successful authentication.

**Detection-quality observation:** The original built-in Wazuh alert reportedly mapped this event to ATT&CK `T1531` (Account Access Removal), which does not describe an isolated failed-login event. Do not label this event alone as `T1110` (Brute Force).

## Evidence integrity note

The original full exported Wazuh JSON for this event was **not supplied** for this recovery. This document and the companion JSON are therefore **curated summaries from the existing investigation**, not raw logs. No passwords are published. Preserve the original screenshots without modification.
