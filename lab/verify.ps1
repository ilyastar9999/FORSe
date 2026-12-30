$ProgressPreference='SilentlyContinue'
"== verify scenario artifacts =="
"local «redacted:secret-source»s:"
Get-LocalUser | ForEach-Object { "  $($_.Name) enabled=$($_.Enabled)" }
"admins:"
Get-LocalGroupMember -SID S-1-5-32-544 | ForEach-Object { "  $($_.Name)" }
"service SupportSvc:"
Get-Service SupportSvc -ErrorAction SilentlyContinue | ForEach-Object { "  $($_.Name) $($_.Status) $($_.StartType)" }
"task:"
schtasks /query /tn "Microsoft\Windows\UpdateCheck" 2>&1 | Select-Object -First 3 | Out-String
"run key:"
(Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue).SupportSync
"files:"
Get-ChildItem 'C:\ProgramData\Temp\Support' -ErrorAction SilentlyContinue | ForEach-Object { "  $($_.Name) $($_.Length)" }
"download:"
Test-Path 'C:\ProgramData\Temp\Support\fake.bin'
"== event counts since scenario =="
$since = (Get-Date).AddMinutes(-10)
foreach ($id in 4688,4720,4732,4625,4648,1102,7045,4698) {
  try { $n = (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$id; StartTime=$since} -ErrorAction Stop).Count } catch { $n = 0 }
  "  Security $id = $n"
}
try { $sm = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; StartTime=$since} -ErrorAction Stop
  $sm | Group-Object Id | Sort-Object Count -Descending | ForEach-Object { "  Sysmon $($_.Name) = $($_.Count)" } } catch { "sysmon err $_" }
"total sysmon records:"; (Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -MaxEvents 1 -ErrorAction SilentlyContinue) -ne $null
