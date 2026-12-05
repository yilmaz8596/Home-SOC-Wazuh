# SOC Analyst Runbooks

These runbooks are **analyst procedures**: how to triage, investigate, document and escalate selected security alerts. They are not claims that containment or response was performed in a production environment. The separate [detection case studies](../detection-scenarios/) record what was actually tested.

| Runbook | Trigger or focus | Related verified case |
|---|---|---|
| [01 — File Integrity Alert Triage](01-file-integrity-alert-triage.md) | Wazuh file addition/modification/deletion rules `554`, `550`, `553` | [Scenario 01](../detection-scenarios/01-file-integrity-monitoring.md) |
| [02 — Failed Login Investigation](02-failed-login-investigation.md) | Windows Event `4625`, Wazuh rule `60122` | [Scenario 02](../detection-scenarios/02-failed-windows-authentication.md) |
| [03 — Brute-Force Incident Response](03-brute-force-incident-response.md) | Correlation rule `100104`, Level 10, MITRE T1110 | [Scenario 03](../detection-scenarios/03-rdp-brute-force-correlation.md) |
| [04 — Sysmon Process Monitoring](04-sysmon-process-monitoring.md) | Sysmon Event ID `1`, custom Notepad lab rule `100103`, Level 5 | [Scenario 04](../detection-scenarios/04-sysmon-process-creation.md) |

## Shared analyst principles

1. Confirm **host, agent, timestamp/timezone, event source, and detection rule**.
2. Preserve the original event and identify the **specific fields** supporting an alert.
3. Distinguish **true detection**, **malicious intent**, and **successful compromise**.
4. Look for related activity, operational context and approved tests before selecting a disposition.
5. Escalate when evidence indicates elevated risk; destructive containment requires authorized incident response approval.
6. Record uncertainties and coverage limitations. Do not assume a missing Wazuh alert means the original OS event did not occur.

The lab tests were performed only on personally managed endpoints and virtual machines.
