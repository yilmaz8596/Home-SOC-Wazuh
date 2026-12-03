# SOC Analyst Runbooks

Runbooks define **how an analyst triages, investigates, escalates, and closes an alert**. They are separate from the completed [detection case studies](../detection-scenarios/), which document what was actually tested and observed.

| Runbook | When to use | Corresponding case | Verification status |
|---|---|---|---|
| [01 — File Integrity Monitoring Alert Triage](01-file-integrity-alert-triage.md) | Unexpected file addition, modification, or deletion (Wazuh 554/550/553) | [Scenario 01](../detection-scenarios/01-file-integrity-monitoring.md) | Lab detection verified; response procedure is guidance |
| [02 — Failed Windows Login Investigation](02-failed-login-investigation.md) | Windows Security 4625 / Wazuh 60122 | [Scenario 02](../detection-scenarios/02-failed-windows-authentication.md) | Lab detection verified; response procedure is guidance |
| [03 — Brute-Force Incident Response](03-brute-force-incident-response.md) | Wazuh custom correlation rule 100104, Level 10 | [Scenario 03](../detection-scenarios/03-rdp-brute-force-correlation.md) | Rule and Level 10 alert verified; production response is guidance |
| [04 — Sysmon Process Monitoring](04-sysmon-process-monitoring.md) | Sysmon Event ID 1 and Wazuh event-channel monitoring | Scenario 04 (in progress) | Local Sysmon event and channel initialization verified; Wazuh alert pending |

## Shared analyst principles

- Verify the **exact host, time, rule ID and source event** before deciding on severity.
- Distinguish **detection success** from malicious intent and from proof of compromise.
- Preserve originals; avoid changing evidence during initial triage.
- Check operational/authorized-change context and request owner confirmation where needed.
- Escalate suspected compromise under an approved incident process. Do not perform disruptive automated containment based solely on a lab-level rule.
- Document gaps explicitly. A missing alert is not always proof of a missing operating-system event.

**Lab safety:** The recorded tests were authorized and performed on personally managed assets. The procedures here do not authorize actions on third-party networks.
