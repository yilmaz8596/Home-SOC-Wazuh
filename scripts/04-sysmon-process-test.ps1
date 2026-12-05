# Scenario 04 — Benign Sysmon Event ID 1 validation on your own Windows 11 host.
# This script launches Notepad and displays matching local Sysmon events.
# It does not install Sysmon, modify security settings, or emulate malicious activity.
$since = (Get-Date).AddMinutes(-1)

Start-Process notepad.exe
Start-Sleep -Seconds 3

$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    ID = 1
    StartTime = $since
} -ErrorAction Stop | Where-Object { $_.Message -match '(?i)notepad\.exe' }

if ($events) {
    $events | Select-Object TimeCreated, Id, RecordId, Message | Format-List
    Write-Host 'Now check Wazuh Threat Hunting: rule.id:100103 on Windows11-Host.'
} else {
    Write-Warning 'No matching local Sysmon Event 1 was found in this window. Check Sysmon and timestamps.'
}
