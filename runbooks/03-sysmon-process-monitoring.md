# Planned Scenario 03 — Sysmon Process Creation Telemetry

**Status:** Not yet executed. This is a runbook, not evidence of a completed investigation.

## Objective
Validate Windows Sysmon Event ID 1 (Process Creation), then configure the Wazuh agent to collect Sysmon's Operational channel. Eventually create and test a custom lab detection rule for selected process activity.

## Phase A: Install and validate Sysmon on Windows VM

Download Sysmon from [Microsoft Sysinternals](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), extract into `C:\Tools\Sysmon`, and open PowerShell **as Administrator**.

```powershell
# Check if Sysmon is already installed
Get-Service *Sysmon* -ErrorAction SilentlyContinue

# Only run this installation command if not already installed
& 'C:\Tools\Sysmon\Sysmon64.exe' -accepteula -i

# Confirm service and channel
Get-Service *Sysmon*
Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'

# Benign process creation to generate Event ID 1
Start-Process notepad.exe

# Confirm event locally (do not assume a SIEM alert yet)
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'
    ID=1
    StartTime=(Get-Date).AddMinutes(-10)
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

## Phase B: Wazuh agent event-channel collection

Edit `C:\Program Files (x86)\ossec-agent\ossec.conf`. Add the following **inside the existing root `ossec_config` element**, not inside `syscheck` or `localfile`:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

If an identical block already exists, do not duplicate it. Save and restart Wazuh agent from Administrator PowerShell:

```powershell
Restart-Service -Name WazuhSvc
Get-Service -Name WazuhSvc
Get-Content 'C:\Program Files (x86)\ossec-agent\ossec.log' -Tail 40
```

Look for a message indicating the Sysmon channel is being monitored.

## Important Wazuh distinction: Ingestion is not the same as an alert

Wazuh's built-in generic Sysmon Process Create rule `61603` is **level 0**. Thus simply opening Notepad may generate a Windows Sysmon Event ID 1 without generating a searchable Wazuh **alert**. The Wazuh `wazuh-alerts-*` index is not a complete archive of all endpoint events.

Validate Windows telemetry first. To prove Wazuh ingestion of low-severity events, investigate archives (if enabled) or create a narrowly scoped custom Wazuh detection rule in the next step. Do not claim success merely because the Sysmon service starts.

## Evidence to collect

- Screenshot of Sysmon event ID 1 from local Event Viewer or PowerShell.
- Wazuh agent log showing the Sysmon channel being monitored.
- After rule engineering, screenshot of a *purposefully generated* level >=3 custom alert matching a benign lab process.
- Note exact rule logic and limitations in the case study.

## References
- [Microsoft Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)
- [Wazuh Windows event-channel setup](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
- [Wazuh default Sysmon rule source](https://github.com/wazuh/wazuh-ruleset/blob/master/rules/0595-win-sysmon_rules.xml)
