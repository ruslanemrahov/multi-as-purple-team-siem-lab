# ==============================================================================
# Windows Wazuh Agent 4.14.12 Silent Installer & Enroller (CorpLAN :8080 Share)
# Served on Zeek-Wazuh-SOC at: http://10.10.20.12:8080/agent.ps1
# Run in elevated Administrator PowerShell on WinServer-AD-DC & Win10-Domain-PC:
#   irm -UseBasicParsing http://10.10.20.12:8080/agent.ps1 | iex
# ==============================================================================

$Msi = "$env:TEMP\wazuh-agent.msi"
Invoke-WebRequest -UseBasicParsing -Uri "http://10.10.20.12:8080/wazuh-agent.msi" -OutFile $Msi
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$Msi`" /q WAZUH_MANAGER=`"10.10.20.12`" WAZUH_AGENT_NAME=`"$env:COMPUTERNAME`""
Restart-Service WazuhSvc
Get-Service WazuhSvc
