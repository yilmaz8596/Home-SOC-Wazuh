# Runbook 01 — File Integrity Monitoring (FIM) Alert Triage

**Use case:** Investigate an unexpected file creation, modification, or deletion reported by Wazuh.  
**Audience:** Tier 1 SOC analyst; escalate to endpoint owner / incident responder as appropriate.  
**Related case:** [Scenario 01 — Windows File Integrity Monitoring](../detection-scenarios/01-file-integrity-monitoring.md)  
**Scope:** Wazuh-managed endpoints; examples below use the owned `Windows10-SOC` Windows 10 lab VM.  
**Status:** Operational *runbook*. The referenced lab's FIM detection was verified on **2026-11-07**; the full real-incident escalation workflow has **not** been exercised in production.

## Detection and initial priority

| Wazuh rule | Meaning in the verified lab | Observed level |
|---|---|---|
| `554` | File added | 5 |
| `550` | File modified / integrity checksum changed | 7 |
| `553` | File deleted | 7 |

A Level 7 alert is not automatically an incident. File changes must be evaluated against asset importance, business context, whether the change was expected, and corroborating activity.

**Example lab scope:** Windows agent `Windows10-SOC` (agent ID `001`), monitored directory `C:\SOC-Lab`, test file `C:\SOC-Lab\test.txt`. These are **reference values**, not production defaults.

## Triage workflow

### 1. Acknowledge and preserve the alert

- Record case ID, analyst, first-seen time, alert timestamp **and timezone**, affected agent/host, rule ID, severity, and file path.
- Open **Wazuh Dashboard → File Integrity Monitoring → Events** or **Threat Hunting → Events**. Set a time range around the alert and filter the affected agent.
- Relevant query in the Wazuh events view:

```text
rule.id:(550 OR 553 OR 554)
```

- Expand the event and copy available FIM metadata (for example `syscheck.path`, action/event, file size and before/after hash values). **Field availability depends on the agent configuration and event type.** Preserve the original alert ID or export if authorized.
- Do not alter or restore the file while collecting initial evidence.

### 2. Determine what changed

Check: Was the file **added**, **modified**, or **deleted**? Was it in a sensitive directory? Was it a configuration file, executable, script, startup item, or ordinary user document? Do several nearby alerts affect related paths?

For a file that still exists, optional **read-only** PowerShell checks on the Windows endpoint:

```powershell
$path = 'C:\SOC-Lab\test.txt'  # Replace with the alert's path
if (Test-Path -LiteralPath $path -PathType Leaf) {
    Get-Item -LiteralPath $path |
      Select-Object FullName, Length, CreationTime, LastWriteTime
    Get-FileHash -LiteralPath $path -Algorithm SHA256
} else {
    Write-Output 'File absent: compare with the deletion alert and authorized change history.'
}
```

Hashing the **current** file does not reconstruct the content of a deleted file. Compare any available FIM before/after hashes, approved baseline, and backup information; do not assume FIM captures the person or process responsible.

### 3. Establish whether the change was authorized

- Check maintenance windows, patch deployment, installation, scheduled jobs, documented owner activity, or approved change tickets.
- Identify the asset owner and intended function of the file.
- If the endpoint has who-data auditing, EDR, or relevant Sysmon events enabled, investigate user/process attribution. **Do not claim process or user attribution from a basic checksum-only FIM event.**
- Correlate with nearby Windows Security events, process creation alerts, persistence changes, or other endpoint signals if available.
- Create a simple timeline of changes (before / during / after) using normalized timestamps.

### 4. Assign a disposition

| Evidence | Analyst action |
|---|---|
| Approved maintenance with matching file, time, and owner | Document change approval; close as **expected / benign true positive** |
| Unrecognized change in low-impact lab/test path | Validate test owner and purpose; document as benign if corroborated |
| Unexplained executable/config/startup modification or repeated changes | Escalate for deeper investigation and possible containment |
| Possible malicious modification, suspicious process, or tampering with security controls | Escalate promptly following the organization's incident plan |
| Missing fields or inconclusive evidence | Keep **undetermined**; request additional telemetry rather than assuming benign/malicious |

### 5. Respond and close

For confirmed suspicious activity, notify the designated incident responder; preserve logs and hashes and coordinate any host isolation, rollback, or credential changes under an approved process. Avoid automatic deletion or quarantine based solely on a FIM alert.

Before closure record: event(s), rationale, source of approval (if applicable), evidence links, disposition, owner, escalation decision, and any improvement needed to reduce false positives.

## Example from this portfolio (verified lab evidence)

| Local time, 2026-11-07 | Action | Wazuh rule |
|---|---|---|
| 08:34:42 | `test.txt` added | `554` |
| 08:35:20 | `test.txt` modified | `550` |
| 08:35:54 | `test.txt` deleted | `553` |

**Observed disposition:** Benign true positive — all three operations were deliberately performed in the authorized lab. **Not observed:** malicious process, attacker attribution, or production incident response.

**Evidence:** [FIM alerts screenshot](../screenshots/01_fim_recent_events.png) · [Scenario 01 investigation](../detection-scenarios/01-file-integrity-monitoring.md)

## Incident note template

```text
Case ID:
Alert time / timezone:
Agent and host:
Rule ID / level:
Affected path:
Change type and before/after hashes (if available):
Business owner / approved change reference:
Correlated endpoint/process/authentication events:
Potential impact:
Evidence preserved (links, IDs):
Disposition (true positive / benign test / false positive / undetermined):
Escalation and response actions:
Closure rationale / follow-up:
```

## References

- [Wazuh FIM proof of concept](https://documentation.wazuh.com/current/proof-of-concept-guide/poc-file-integrity-monitoring.html)
- [Wazuh FIM configuration](https://documentation.wazuh.com/current/user-manual/capabilities/file-integrity/how-to-configure-fim.html)
