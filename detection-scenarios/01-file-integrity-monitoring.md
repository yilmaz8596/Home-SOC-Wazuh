# Detection Scenario 01 — Windows File Integrity Monitoring

**Status:** Completed and verified on November 7, 2026.

## Objective
Validate that a Windows Wazuh agent detects addition, modification, and deletion of a test file in a specified monitored directory.

## Scope and setup
- Authorized Windows 10 virtual machine: `Windows10-SOC`.
- Monitored path: `C:\SOC-Lab`.
- FIM configured inside the existing `syscheck` section in the Wazuh agent `ossec.conf` with `realtime="yes"`.
- Wazuh manager hosted on Ubuntu Server.

## Controlled actions
1. Create `C:\SOC-Lab\test.txt` with benign text.
2. Append additional benign text.
3. Delete the test file.

## Observed results

| Local date/time | File | Action | Wazuh rule | Level | Rule description |
|---|---|---|---|---|---|
| Nov 7, 2026 08:34:42.828 | `c:\soc-lab\test.txt` | Added | `554` | `5` | File added to the system |
| Nov 7, 2026 08:35:20.655 | `c:\soc-lab\test.txt` | Modified | `550` | `7` | Integrity checksum changed |
| Nov 7, 2026 08:35:54.978 | `c:\soc-lab\test.txt` | Deleted | `553` | `7` | File deleted |

**Outcome:** 3/3 anticipated file operations generated visible Wazuh FIM alerts. The screenshots prove detection of changes within this test path; they do not prove coverage for other directories or persistence under all load conditions.

## Analyst triage
- **Disposition:** Benign true positive — expected file changes generated deliberately during test.
- **No observed compromise:** No evidence of malware, unauthorized access, or data theft.
- **Operational lesson:** In production, a file modification alert requires correlation with the user, process, time and change-management context before inferring malicious activity.

## Evidence
![Three Wazuh FIM events](../screenshots/01_fim_recent_events.png)

## Recommendations
- Define priority directories for FIM and avoid noisy locations.
- Establish change approval and alert triage workflows.
- Validate detections after agent configuration changes.
- Consider enriched process-creation telemetry with Sysmon to investigate *which process* altered a file.
