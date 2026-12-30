$ProgressPreference = 'SilentlyContinue'
"=== host ==="
"hostname: $(hostname)"
"user: $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
"admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
"os: $((Get-CimInstance Win32_OperatingSystem).Caption) build $((Get-CimInstance Win32_OperatingSystem).BuildNumber) $((Get-CimInstance Win32_OperatingSystem).Version)"
"ram_gb: $([math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,2))"
"=== audit (enabled subcategories) ==="
$a = auditpol /get /category:* /r 2>$null | ConvertFrom-Csv
$a | Where-Object { $_.'Inclusion Setting' -ne 'No Auditing' } | ForEach-Object { "  {0} :: {1}" -f $_.Subcategory, $_.'Inclusion Setting' }
"=== services of interest ==="
Get-Service Sysmon,Sysmon64,WinDefend,EventLog,ssh* -ErrorAction SilentlyContinue | ForEach-Object { "  {0} {1} [{2}]" -f $_.Name, $_.Status, $_.StartType }
"=== defender ==="
$mp = Get-MpComputerStatus
"  rt=$($mp.RealTimeProtectionEnabled) am=$($mp.AMServiceEnabled) tamper=$($mp.IsTamperProtected)"
"=== rdp ==="
"  fDenyTSConnections=$((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue).fDenyTSConnections)"
"=== local admins ==="
Get-LocalGroupMember -SID S-1-5-32-544 -ErrorAction SilentlyContinue | ForEach-Object { "  $($_.Name)" }
"=== local users ==="
Get-LocalUser | ForEach-Object { "  $($_.Name) enabled=$($_.Enabled) lastlogon=$($_.LastLogon)" }
"=== event log sizes ==="
Get-WinEvent -ListLog Security,System,Application,'Microsoft-Windows-PowerShell/Operational','Microsoft-Windows-TaskScheduler/Operational' -ErrorAction SilentlyContinue | ForEach-Object { "  {0}: records={1} max={2}MB enabled={3} last={4}" -f $_.LogName, $_.RecordCount, [int]($_.MaximumSizeInBytes/1MB), $_.IsEnabled, $_.LastWriteTime }
"=== recent 4624 logon types count ==="
try { $x = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 500 -ErrorAction Stop; "  4624 sampled: $($x.Count)" } catch { "  4624: $_" }
"=== disk ==="
Get-PSDrive C | ForEach-Object { "  used=$([math]::Round($_.Used/1GB,2))GB free=$([math]::Round($_.Free/1GB,2))GB" }
"=== ip ==="
Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -ne '127.0.0.1' | ForEach-Object { "  $($_.InterfaceAlias) $($_.IPAddress)/$($_.PrefixLength)" }
