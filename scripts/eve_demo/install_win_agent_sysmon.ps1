# Run as Administrator in PowerShell on Win1 and Win2
# Example:
#   powershell -ExecutionPolicy Bypass -File install_win_agent_sysmon.ps1 -AgentName Win1
param(
    [string]$AgentName = $env:COMPUTERNAME,
    [string]$WazuhManager = "192.168.65.161",
    [string]$WazuhVersion = "4.14.9"
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host "=== [1/5] Configuring Firewall & Audit Policies for $AgentName ==="
Enable-NetFirewallRule -DisplayGroup "File and Printer Sharing" -ErrorAction SilentlyContinue
Enable-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue
Enable-PSRemoting -Force -ErrorAction SilentlyContinue
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f | Out-Null
New-Item -ItemType Directory -Path "C:\Demo_Data" -Force | Out-Null

Write-Host "=== [2/5] Installing Sysmon (auto-detect x86/x64) ==="
New-Item -ItemType Directory -Path "C:\Sysmon" -Force | Out-Null
$is64 = [Environment]::Is64BitOperatingSystem
$sysmonBin = if ($is64) { "Sysmon64.exe" } else { "Sysmon.exe" }
$sysmonExePath = "C:\Sysmon\$sysmonBin"
$sysmonCfgPath = "C:\Sysmon\sysmonconfig.xml"

Invoke-WebRequest -Uri "https://live.sysinternals.com/$sysmonBin" -OutFile $sysmonExePath
Invoke-WebRequest -Uri "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" -OutFile $sysmonCfgPath
& $sysmonExePath -accepteula -i $sysmonCfgPath

Write-Host "=== [3/5] Installing Wazuh Agent $WazuhVersion ($AgentName -> $WazuhManager) ==="
$msiPath = "$env:TEMP\wazuh-agent-$WazuhVersion.msi"
$msiUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion-1.msi"
Invoke-WebRequest -Uri $msiUrl -OutFile $msiPath
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msiPath`" /q WAZUH_MANAGER=`"$WazuhManager`" WAZUH_AGENT_NAME=`"$AgentName`" WAZUH_REGISTRATION_SERVER=`"$WazuhManager`""

Write-Host "=== [4/5] Updating ossec.conf with Sysmon, PowerShell & FIM C:\Demo_Data ==="
$ossecConf = if (Test-Path "C:\Program Files (x86)\ossec-agent\ossec.conf") {
    "C:\Program Files (x86)\ossec-agent\ossec.conf"
} else {
    "C:\Program Files\ossec-agent\ossec.conf"
}

[xml]$xml = Get-Content $ossecConf
$contentRaw = Get-Content $ossecConf -Raw

if ($contentRaw -notmatch "Microsoft-Windows-Sysmon/Operational") {
    $block = @"
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
</ossec_config>
"@
    $contentRaw = $contentRaw -replace "</ossec_config>\s*$", $block
}

if ($contentRaw -notmatch "C:\\Demo_Data") {
    $contentRaw = $contentRaw -replace "</syscheck>", "  <directories realtime=`"yes`">C:\Demo_Data</directories>`r`n  </syscheck>"
}

Set-Content -Path $ossecConf -Value $contentRaw -Encoding UTF8

Write-Host "=== [5/5] Restarting WazuhSvc ==="
Restart-Service WazuhSvc
Get-Service WazuhSvc | Format-Table Name, Status, StartType
Test-NetConnection $WazuhManager -Port 1514 | Format-Table ComputerName, RemotePort, TcpTestSucceeded
