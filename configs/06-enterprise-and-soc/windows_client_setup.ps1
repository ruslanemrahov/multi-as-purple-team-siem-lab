# ==============================================================================
# Windows 10 Enterprise Client Setup (Win10-Domain-PC: 10.10.20.11)
# Configures static IP, points DNS to AD DC (10.10.20.10), imports Lab Root CA,
# enables Domain Firewall profile access from SSL-VPN subnet, and joins domain
# ==============================================================================

$IfAlias = (Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1).Name
Set-NetIPInterface -InterfaceAlias $IfAlias -Dhcp Disabled -ErrorAction SilentlyContinue
Get-NetIPAddress -InterfaceAlias $IfAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -ne "10.10.20.11" } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
if (-not (Get-NetIPAddress -InterfaceAlias $IfAlias -IPAddress "10.10.20.11" -ErrorAction SilentlyContinue)) {
    Remove-NetRoute -InterfaceAlias $IfAlias -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $IfAlias -IPAddress 10.10.20.11 -PrefixLength 24 -DefaultGateway 10.10.20.1
}
Set-DnsClientServerAddress -InterfaceAlias $IfAlias -ServerAddresses ("10.10.20.10")

if (Test-Path "C:\sim-internet-root-ca.cer") {
    Import-Certificate -FilePath "C:\sim-internet-root-ca.cer" -CertStoreLocation "Cert:\LocalMachine\Root"
}

# Enable Mozilla Firefox Enterprise Root CA Trust (reads Cert:\LocalMachine\Root like Edge/Chrome)
New-Item -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates" -Force | Out-Null
New-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates" -Name "ImportEnterpriseRoots" -Value 1 -PropertyType DWord -Force | Out-Null

# Permit administrative diagnostics from Corporate LAN and Routed SSL-VPN Pool
New-NetFirewallRule -DisplayName "Allow-Corp-And-VPN-Diagnostics" `
    -Direction Inbound -Action Allow -Profile Domain,Private `
    -RemoteAddress @("10.10.20.0/24", "10.212.134.0/24") -ErrorAction SilentlyContinue

# Optional: Install Wazuh Agent if Wazuh Manager (10.10.20.12:1514) is active
if (Test-NetConnection -ComputerName 10.10.20.12 -Port 1514 -InformationLevel Quiet -WarningAction SilentlyContinue) {
    $MsiPath = "$env:TEMP\wazuh-agent.msi"
    $LocalShareUri = "http://10.10.20.12:8080/wazuh-agent.msi"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $LocalShareUri -OutFile $MsiPath -TimeoutSec 5
    } catch {
        Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi" -OutFile $MsiPath
    }
    Start-Process msiexec.exe -Wait -ArgumentList "/i `"$MsiPath`" /q WAZUH_MANAGER=`"10.10.20.12`" WAZUH_AGENT_NAME=`"Win10-Domain-PC`""
    Start-Service WazuhSvc -ErrorAction SilentlyContinue
}

if ((Get-WmiObject Win32_ComputerSystem).Domain -ne "victim.corp") {
    Add-Computer -DomainName "victim.corp" -Restart
}
