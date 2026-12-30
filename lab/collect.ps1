$ProgressPreference = 'SilentlyContinue'
$stage = 'C:\ProgramData\forse-lab\collect'
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage | Out-Null
Copy-Item -Recurse 'C:\Windows\System32\winevt\Logs' "$stage\evtx" -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path "$stage\hives" | Out-Null
Copy-Item 'C:\Windows\System32\config\SYSTEM','C:\Windows\System32\config\SOFTWARE','C:\Windows\System32\config\SAM','C:\Windows\System32\config\SECURITY','C:\Windows\System32\config\DEFAULT','C:\Windows\System32\config\SYSTEM.LOG1','C:\Windows\System32\config\SYSTEM.LOG2' "$stage\hives" -ErrorAction SilentlyContinue
Copy-Item 'C:\Users\User\NTUSER.DAT' "$stage\hives\NTUSER.DAT" -ErrorAction SilentlyContinue
Copy-Item 'C:\Users\User\AppData\Local\Microsoft\Windows\UsrClass.dat' "$stage\hives\UsrClass.dat" -ErrorAction SilentlyContinue
Copy-Item -Recurse 'C:\Windows\Prefetch' "$stage\prefetch" -ErrorAction SilentlyContinue
Copy-Item -Recurse 'C:\ProgramData\Temp\Support' "$stage\Support" -ErrorAction SilentlyContinue
Copy-Item 'C:\ProgramData\forse-lab\scenario.ps1','C:\ProgramData\forse-lab\verify.ps1' "$stage" -ErrorAction SilentlyContinue
Get-ChildItem -Recurse $stage | Measure-Object Length -Sum | ForEach-Object { "staged bytes: $($_.Sum)" }
Remove-Item 'C:\ProgramData\forse-lab\artifacts.zip' -ErrorAction SilentlyContinue
Compress-Archive -Path "$stage\*" -DestinationPath 'C:\ProgramData\forse-lab\artifacts.zip' -CompressionLevel Fastest -Force
(Get-Item 'C:\ProgramData\forse-lab\artifacts.zip').Length
