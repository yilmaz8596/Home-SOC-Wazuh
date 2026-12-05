# Scenario 01 — File Integrity Monitoring: Evidence Record

**Evidence status:** Existing lab detection verified on **November 7, 2026**. This is a **curated evidence record**, not an original Wazuh alert export. The observations below are taken from the repository's existing [Scenario 01 investigation](../detection-scenarios/01-file-integrity-monitoring.md) and its retained screenshots.

## Scope and method

- **Endpoint:** Windows 10 VM, Wazuh agent `Windows10-SOC`.
- **Monitored path:** `C:\SOC-Lab\test.txt` (reported by Wazuh as `c:\soc-lab\test.txt`).
- **Telemetry:** Wazuh File Integrity Monitoring (FIM), enabled for `C:\SOC-Lab` with real-time file monitoring.
- **Test:** Intentionally create, append to, and delete a harmless text file on the owned lab VM.
- **Date and timezone:** 2026-11-07, Türkiye time (UTC+03:00).

## Observed alerts

| Local time | Operation | Rule ID | Level | Wazuh rule description |
|---|---|---|---|---|
| 08:34:42.828 | File created | `554` | 5 | File added to the system |
| 08:35:20.655 | File modified | `550` | 7 | Integrity checksum changed |
| 08:35:54.978 | File deleted | `553` | 7 | File deleted |

**Detection result:** All three intended file operations produced an alert in the documented environment (**3/3**). This does not establish monitoring outside the configured directory.

## Original screenshot evidence

![Wazuh FIM alerts for file creation, modification, and deletion](../screenshots/01_fim_recent_events.png)

- **Image:** [`screenshots/01_fim_recent_events.png`](../screenshots/01_fim_recent_events.png)
- **Reproduction script:** [`scripts/01-fim-test.ps1`](../scripts/01-fim-test.ps1)
- **Agent configuration excerpt:** [`configurations/fim-config.xml`](../configurations/fim-config.xml)
- **Investigation:** [`detection-scenarios/01-file-integrity-monitoring.md`](../detection-scenarios/01-file-integrity-monitoring.md)
- **Triage procedure:** [`runbooks/01-file-integrity-alert-triage.md`](../runbooks/01-file-integrity-alert-triage.md)

## SOC interpretation

**Disposition:** Authorized, **benign true positive**. The three alerts correspond to deliberately executed file operations, not a demonstrated intrusion.

**Limits:** The existing case record does not provide original raw alert JSONs, hashes for each before/after state, process attribution, or an enterprise change ticket. Do not infer file contents, the user/process responsible for every change, or production FIM coverage.

## Evidence integrity note

This Markdown file and the companion JSON are documentation **reconstructed from the existing portfolio case study**. They are **not newly collected endpoint events** and must not be represented as original Wazuh exports. Keep the original screenshot files unchanged.
