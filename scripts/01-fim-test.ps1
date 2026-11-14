# Scenario 01: Windows File Integrity Monitoring
# Run only on the authorized Windows test endpoint.
# Ensure the Wazuh agent is running and the initial FIM scan has finished.
$path = 'C:\SOC-Lab\test.txt'
New-Item -ItemType Directory -Path 'C:\SOC-Lab' -Force | Out-Null
Set-Content -Path $path -Value 'Initial SOC test'
Start-Sleep -Seconds 15
Add-Content -Path $path -Value 'File modification detected'
Start-Sleep -Seconds 15
Remove-Item -Path $path
Write-Host 'Scenario 01 complete: verify Wazuh rules 554, 550, and 553.'
