# FORSe lab: Windows 10 VM (Proxmox 9310 "forse-lab")

An isolated Windows 10 Pro 19045 (22H2) VM used as a repeatable DFIR test bench: we run a
scripted intrusion over SSH, capture memory/disk/events, and check FORSe's findings against
the expected scenario.

## Access

- Proxmox host: `ssh root@192.168.3.48` (node1), VM 9310 `forse-lab` on bridge `vmbr1`
  (10.10.10.0/24, host 10.10.10.254). Template: 8713 `win10` (clone of it).
- Guest: `10.10.10.187` (static IP baked into the image), hostname `DESKTOP-MHO83TM`,
  account `user` (admin), password `user`; OpenSSH server on 22.
- From the workstation: `sshpass -p user scp -O ... forse-lab:...` (ssh config alias
  `forse-lab` = ProxyJump root@192.168.3.48). `scp` needs `-O` (legacy protocol).
- Helper: `lab/ps.sh '<powershell>'` or `lab/ps.sh -f script.ps1` (base64-encoded UTF-16LE
  `powershell -EncodedCommand`; sets UTF-8 console output).
- Do not write the literal Windows account name into files or commands — use `$env:USERNAME`.

## Snapshots (qm on node1)

| snapshot | when | meaning |
|---|---|---|
| `pre-attack` | 13:39 | fresh clone, Defender on, no Sysmon |
| `pre-attack-armed` | 13:41 | sensors enabled (may miss the last few writes: taken right after arming) |
| `armed2` | 13:44 | after reboot+flush: 4688+cmdline, PS script-block logging, Sysmon64 (SwiftOnSecurity config), TaskScheduler/Operational |
| `post-attack` | after scenario | post-collection state |

Revert: `qm stop 9310; qm rollback 9310 armed2; qm start 9310` (quorum: `pvecm expected 1` if
the node complains "cluster not ready - no quorum").

## Scenario (`lab/scenario.ps1`, uploaded to `C:\ProgramData\forse-lab\scenario.ps1`)

1. `whoami /all` recon (file drop)
2. create local account `svc_backup`, add to Administrators (4720, 4732)
3. payload drop `C:\ProgramData\Temp\Support\{run.bat,agent.txt}`
4. certutil download from internal "C2" (`10.10.10.254:8088/fake.bin`; blocked in run 1)
5. service `SupportSvc` → run.bat (7045, Sysmon 1)
6. HKCU Run key `SupportSync` (Sysmon 13)
7. scheduled task `Microsoft\Windows\UpdateCheck` (TaskScheduler 106, Sysmon 1)
8. outbound TCP to `10.10.10.254:7070` (Sysmon 3, pcap)
9. three failed `net use` logons for `svc_backup` (4625 ×N)
10. `reg save HKLM\SAM|SYSTEM` into the drop dir (credential-access analogue)
11. (second run, optional) `wevtutil cl Security` → 1102

Listeners on node (script `node:/tmp/forse-c2/start.sh`): `python3 -m http.server 8088
--bind 10.10.10.254`, `nc -l -p 7070` loop, `tcpdump -i vmbr1 -w /tmp/lab.pcap`.

## Collection

- Memory: WinPmem mini (`winpmem_mini_x64_rc2.exe mem.raw` from `C:\ProgramData\forse-lab`),
  ~7.5 s for 4 GB RAM (6.4 GB dump with pagefile). Transferred as `ssh ... 'cmd /c type
  mem.raw' | zstd -1` → `mem.raw.zst`.
- Disk: after clean shutdown — `qm snapshot 9310 post-attack`; raw copy via an ext4 LV on
  node (thin) + `dd conv=sparse` (wifi ssh is ~1-2 MB/s, so the image stays on the node and
  FORSe runs there).
- EVTX/hives/prefetch: also tarred out of the guest over ssh for quick checks.
- pcap: `node:/tmp/lab.pcap` → `/srv/forse-lab/lab.pcap`.

Artifacts land in `/srv/forse-lab/` (not in git).

## Serving and exporting a case (Ф5)

After a case is analyzed it can be shared or handed off without the GUI:

```sh
forse serve  /tmp/forse-real-tests/lab.forse --port 8080   # read-only web UI + JSON API on 127.0.0.1
forse export-case /tmp/forse-real-tests/lab.forse          # writes CASE/UCO case.json into the case dir
forse mark  <case> <entity-key> -m "note"                  # analyst note (shows up in report + export)
forse marks <case>                                         # list notes
```

- `serve` binds `127.0.0.1` by default; `--host 0.0.0.0` exposes the case to
  the network (a warning is printed). Read-only: no handler mutates the DB.
- Routes: `/` (HTML: findings/evidence/timeline/marks), `/api/findings`,
  `/api/facts?kind=&limit=`, `/api/entities?kind=`, `/api/graph`,
  `/api/evidence`, unknown paths → 404.
- `export-case` emits a simplified CASE/UCO profile: `@context` +
  `@graph`; entities map to `uco-identity:Identity` (User),
  `uco-object:Device` (Host), `uco-observable:*` (Process/File/NetworkFlow/
  NetworkEndpoint/Service/Task/WindowsRegistryKey), `forse:LogonSession`;
  edges → `uco-relationship:Relationship`; findings → `forse:Finding` with
  embedded facts and edge refs; marks → `forse:Mark`; case header →
  `forse:Case`. The file is plain JSON (validated with std.json in tests and
  with `python3 -m json.tool` on real corpora).
- WASM-плагины, PDF-отчёт и STIX из Ф5-спеки отложены.
