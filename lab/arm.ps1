# Arm the lab VM with sensors before the attack scenario (setup, not part of the attack).
$ErrorActionPreference = 'Continue'
"== enabling 4688 (Process Creation) with command line =="
auditpol /set /subcategory:"{0CCE922B-69AE-11D9-BED3-505054503030}" /success:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
"== enabling PowerShell script block logging =="
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1 -Type DWord
"== enabling TaskScheduler/Operational log =="
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true
"== installing Sysmon =="
$dir = 'C:\ProgramData\forse-lab'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -UseBasicParsing -Uri 'https://live.sysinternals.com/Sysmon64.exe' -OutFile "$dir\Sysmon64.exe"
Invoke-WebRequest -UseBasicParsing -Uri 'https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml' -OutFile "$dir\sysmonconfig.xml"
if (-not (Get-Service Sysmon64 -ErrorAction SilentlyContinue)) {
  & "$dir\Sysmon64.exe" -accepteula -i "$dir\sysmonconfig.xml" | Out-String
}
Get-Service Sysmon64 | ForEach-Object { "  sysmon64: $($_.Status)" }
"== done =="
