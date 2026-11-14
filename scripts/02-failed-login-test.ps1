# Scenario 02: Intentional authentication failure against local lab VM only.
# Uses a nonexistent account and prompts for a disposable dummy password.
# Do not test against production systems or real accounts.
net use \\127.0.0.1\IPC$ /user:.\SOC-Lab-Invalid *
# System error 1326 is expected.
Get-WinEvent -FilterHashtable @{
    LogName = 'Security'
    ID = 4625
    StartTime = (Get-Date).AddMinutes(-15)
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
