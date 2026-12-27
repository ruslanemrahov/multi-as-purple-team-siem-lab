# ==============================================================================
# Windows Server 2016 Active Directory & DNS Setup (WinServer-AD-DC: 10.10.20.10)
# Configures static IP, installs AD DS + DNS for victim.corp, sets Conditional
# Forwarder for .apt -> 198.18.18.12 + upstream 8.8.8.8, and imports Lab Root CA
# ==============================================================================

$IfAlias = (Get-NetAdapter | Where-Object Status -eq "Up" | Select-Object -First 1).Name
Set-NetIPInterface -InterfaceAlias $IfAlias -Dhcp Disabled -ErrorAction SilentlyContinue
Get-NetIPAddress -InterfaceAlias $IfAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -ne "10.10.20.10" } |
    Remove-NetIPAddress -Confirm:$false -ErrorAction SilentlyContinue
if (-not (Get-NetIPAddress -InterfaceAlias $IfAlias -IPAddress "10.10.20.10" -ErrorAction SilentlyContinue)) {
    Remove-NetRoute -InterfaceAlias $IfAlias -DestinationPrefix "0.0.0.0/0" -Confirm:$false -ErrorAction SilentlyContinue
    New-NetIPAddress -InterfaceAlias $IfAlias -IPAddress 10.10.20.10 -PrefixLength 24 -DefaultGateway 10.10.20.1
}
Set-DnsClientServerAddress -InterfaceAlias $IfAlias -ServerAddresses ("127.0.0.1", "8.8.8.8")

# Step 1: Install AD DS and Promote to Domain Controller (Run once; reboots automatically)
if ((Get-WmiObject Win32_ComputerSystem).PartOfDomain -eq $false) {
    Install-WindowsFeature -Name AD-Domain-Services, DNS -IncludeManagementTools
    $SafeModePw = ConvertTo-SecureString "LabAdmin2026!Safe" -AsPlainText -Force
    Install-ADDSForest `
        -DomainName "victim.corp" `
        -DomainNetbiosName "VICTIM" `
        -SafeModeAdministratorPassword $SafeModePw `
        -InstallDns:$true `
        -Force:$true
    return
}

# Step 2: Run after reboot — Configure DNS Forwarders, Lab Root CA & Sample Users
Set-DnsServerForwarder -IPAddress "8.8.8.8" -UseRootHint $false
Add-DnsServerConditionalForwarderZone -Name "apt" -MasterServers 198.18.18.12 -ErrorAction SilentlyContinue

if (Test-Path "C:\sim-internet-root-ca.cer") {
    Import-Certificate -FilePath "C:\sim-internet-root-ca.cer" -CertStoreLocation "Cert:\LocalMachine\Root"
}

$UserPw = ConvertTo-SecureString "CorpUser2026!Pass" -AsPlainText -Force
New-ADUser -Name "Eldar Mammadov" -SamAccountName "e.mammadov" -UserPrincipalName "e.mammadov@victim.corp" `
    -AccountPassword $UserPw -Enabled $true -PasswordNeverExpires $true -ErrorAction SilentlyContinue

# Optional: Install Wazuh Agent if Wazuh Manager (10.10.20.12:1514) is active
if (Test-NetConnection -ComputerName 10.10.20.12 -Port 1514 -InformationLevel Quiet -WarningAction SilentlyContinue) {
    $MsiPath = "$env:TEMP\wazuh-agent.msi"
    $LocalShareUri = "http://10.10.20.12:8080/wazuh-agent.msi"
    try {
        Invoke-WebRequest -UseBasicParsing -Uri $LocalShareUri -OutFile $MsiPath -TimeoutSec 5
    } catch {
        Invoke-WebRequest -UseBasicParsing -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.12-1.msi" -OutFile $MsiPath
    }
    Start-Process msiexec.exe -Wait -ArgumentList "/i `"$MsiPath`" /q WAZUH_MANAGER=`"10.10.20.12`" WAZUH_AGENT_NAME=`"WinServer-AD-DC`""
    Start-Service WazuhSvc -ErrorAction SilentlyContinue
}

Write-Host "[OK] AD Domain victim.corp and DNS Conditional Forwarder (.apt -> 198.18.18.12) configured."
