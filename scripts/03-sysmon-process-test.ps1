# Planned Scenario 03: Sysmon process telemetry, NOT YET VERIFIED.
# Run only after Sysmon is installed and configured on the authorized Windows VM.
Start-Process notepad.exe
Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    ID = 1
    StartTime = (Get-Date).AddMinutes(-10)
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
