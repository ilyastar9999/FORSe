# Lab round 1 — Windows 10 VM 9310 «forse-lab» (2026-12-30)

First end-to-end run of the FORSe pipeline on a freshly attacked lab VM: arm → snapshot →
scenario → collect → `forse add/analyze` → compare with expectations.

## Setup

- VM 9310 (clone of template 8713 `win10`), Windows 10 Pro 19045, host `DESKTOP-MHO83TM`,
  10.10.10.187, account `user`/`user` (admin), OpenSSH. 4 GB RAM, 60 GB disk (22 GB used).
- Sensors (arm.ps1 + reboot → snapshot `armed2`): 4688 + cmdline, PowerShell script-block
  logging, TaskScheduler/Operational enabled, Sysmon64 with SwiftOnSecurity config.
- Scenario (scenario.ps1): account `svc_backup` + Administrators, payload drop
  `C:\ProgramData\Temp\Support\`, certutil download (failed: Defender/URL), service
  `SupportSvc`→run.bat, HKCU Run key `SupportSync`, scheduled task `\Microsoft\Windows\UpdateCheck`,
  TCP connect to 10.10.10.254:7070, 3× `net use` wrong password, `reg save HKLM\SAM|SYSTEM`.
- Collect: EVTX set (Security, System, Application, PowerShell, TaskScheduler, Sysmon) +
  Prefetch + drop dir + script (`artifacts.zip`); WinPmem memory dump (6.4 GB); pcap on
  `vmbr1`; disk image (raw copy on node).

## Results of `forse add` + `forse analyze` on the EVTX set

11 426 facts, 1 814 entities, 4 585 edges, **10 findings** (9 rules):

| finding | severity | rule | expected? |
|---|---|---|---|
| Account created: `svc_backup` | medium | corr.account_created | yes (4720 @ 10:45:44) |
| Local privileged group add: member `…-1002` → Администраторы (S-1-5-32-544) | high | corr.local_admin_add | yes (4732) |
| Service from user-writable path: Support Service (`…\ProgramData\Temp\Support\run.bat`) | high | corr.service_user_path | yes (7045) |
| Scheduled task registered: `\Microsoft\Windows\UpdateCheck` | medium | corr.task_created | yes (TaskScheduler 106) |
| Failed logon burst for user: 7 attempts | medium | corr.bruteforce | partial (SSH 4625 type 8; the 3 `net use` failures produced no 4625) |
| Account created: WDAGUtilityAccount / defaultuser0 / user | medium | corr.account_created | background (image build, 2026-11-06) |
| Local admin add `…-1000`, `…-1001` | high | corr.local_admin_add | background (image build) |

## Gaps found and fixed in this round

1. **EVTX chunk scan**: the header field "number of chunks" (u16 @42) is stale after the log
   grows (17 vs 55 real chunks) — parser was reading only the first 17 chunks and losing all
   events newer than 10:42. Fix: scan `(size-4096)/65536` chunks; bad-magic chunks are skipped.
   Effect: 2 850 → 11 426 facts.
2. **EventData values carry a trailing NUL** (`svc_backup\0`) in substitution strings; JSON
   escaping turned it into a space (`"svc_backup "`). Fix: `clean_str()` trims control bytes on
   both ends.
3. **service_user_path false positives**: Defender platform/definition services live under
   `C:\ProgramData\Microsoft\Windows Defender\…`, and WinPmem registers a temp driver
   `…\AppData\Local\Temp\pme*.tmp` — whitelisted.
4. **New rules**: `corr.local_admin_add` (4732, by well-known SID S-1-5-32-544 etc., since group
   names are localized) and `corr.task_created` (TaskScheduler 106, skip known updater tasks).
5. **Event log copy is racy**: Copy-Item of a live Security.evtx gave a file that still lacked
   the newest records; the service flushes lazily. Re-copy later (or stop EventLog) — the final
   copy had all events. Collected after a pause; verified via Get-WinEvent -Path.
6. **Security.evtx without 4688 baseline**: 4688 events and cmdline only appeared after
   arming — expected.
7. **Sysmon 3 did not record the 7070 connection** (only sshd→22 and a rundll32→443); the
   connection is visible in the pcap: `10.10.10.187:49701 → 10.10.10.254:7070`, 7 bytes
   payload. (Sensor coverage gap, noted for the pcap parser.)

## Not yet covered by the pipeline

- Registry hives (SYSTEM/SOFTWARE/SAM/NTUSER.DAT) — need a regf parser; Run key evidence exists
  only on disk (Sysmon 13 had no entry for HKCU Run in this config run — 1729 Sysmon 13 events
  present, none for SupportSync).
- Prefetch, USN journal: parsers pending (USN would give file-create timestamps for the drop).
- Memory dump: collected (winpmem), no memory parser yet.
- pcap: collected, no pcap parser yet.
- 106 task creation: for 4698 no audit event (Other Object Access not enabled), rule uses 106.
- `net use` bad logons: no 4625 generated → bruteforce rule fired on SSH 4625 instead.


## Whole-disk run (raw copy on the node)

Because the Wi-Fi ssh pipe to the node is ~1 MB/s, the 60 GB VM disk was copied on the node
itself (`lvcreate -V 60G -T pve/data -n forse-raw` + ext4 + `dd if=/dev/pve/vm-9310-disk-0
conv=sparse` → 24 GB on disk) and FORSe ran there (`/tmp/forse` runs on Debian glibc 2.41).

```
/tmp/forse add lab4.forse /mnt/forse-raw/disk.raw --host DESKTOP-MHO83TM
  image: ntfs volumes 2, embedded evtx 189, facts 80233          (52.9 s incl. sha256 of 60 GB)
/tmp/forse analyze lab4.forse
  facts scanned 80233, new entities 1941, new edges 4895
  rules: 9 rules, new findings 11
```

Findings from the image match the EVTX-only run (account svc_backup, local admin add ×3,
SupportSvc service, UpdateCheck task, bruteforce, log-cleared 1102 ×53 aggregated, plus
background image-build accounts).

Pipeline fixes found by this run:
- `detect_path` read only 128 bytes → MBR disk seen as `unknown`. Now reads 512 bytes and
  `Format.RawDisk` (`how: "mbr"`); `ingest_raw_image` reads via `ewf_open_raw` (fake EwfImage
  chunk table over the raw file).
- `forse` raw support: detected by MBR 0x55AA + partition entries; NTFS volumes 2; 189 evtx
  extracted and parsed; 80 233 facts.

## Open items

- Memory dump parser — done (see below). LNK parser — done (see below).


## Registry (done after the round)

`forse add` now understands `registry_hive` (regf) evidence: SYSTEM → services (ImagePath,
Start, Type, DisplayName, ObjectName), SAM → user names + RIDs, SOFTWARE/NTUSER.DAT → Run /
RunOnce values. The image pipeline also pulls SYSTEM/SOFTWARE/SAM/SECURITY/DEFAULT and
NTUSER.DAT out of the NTFS volume and ingests them.

- Lab hives (`artifacts/Support/system.save`, `sam.save`): 616 services + 6 SAM users → finding
  `corr.reg_service_writable`: "Registry service pointing to a writable location: SupportSvc
  (C:\ProgramData\Temp\Support\run.bat)".
- Szechuan DC01 (hives extracted from the image): 398 services, 3 Run keys (SOFTWARE), 2 SAM
  users → finding `corr.reg_run_key_suspicious`: Run key `coreupdate` →
  `%COMSPEC% /b /c start /b /min powershell -nop -w hidden -c "…iex(…FromBase64String((Get-Item
  'HKLM:Software\9sEoCawv').GetValue('45SVAG2o')))"` — the real persistence of the case.
  Re-running DC01 with the current binary: 85 733 EVTX facts + 403 registry facts → 17 findings
  (also `corr.external_logon`: RDP type 10 from 194.61.24.102 as Administrator, and
  `service_user_path` on the FTK/AD driver in Temp).


## USN journal ($Extend\$UsnJrnl:$J)

NTFS reader now exposes named $DATA streams and sparse runs (`ntfs_read_stream`,
`read_runs_into`); the image pipeline finds `$UsnJrnl`, reads `$J` (9.2 MB in Szechuan DC01),
registers it as evidence (`usn_journal`) and ingests `win.usn.file` facts (one per FRN:
name, parent, first/last time, count, reason mask, created flag).

- Szechuan DC01: 82 085 USN records → 11 564 files, 8 476 with FILE_CREATE; exact match with
  an independent Python parser. `forse add` total: 97 700 facts (14.7 s), analyze 2.6 s.
- New rule `corr.usn_service_link` (file created in USN ≤15 min before a service with an
  absolute ImagePath is registered): after skipping %SystemRoot%-relative Windows components it
  fires exactly on `C:\Windows\System32\coreupdater.exe` → service `coreupdater`
  (same cluster as the `coreupdate` Run key). 18 findings total on DC01.

## FORSe Studio — native desktop UI (pkg/ui)

`studio/` (package `forse.ui`, binary `forse-studio`) is the first native GUI over a case:
findings list | interactive timeline graph | inspector.

- window 1240x760, dark theme; top bar: case, counts, Fit / Expand / Clear.
- left: findings (click -> focus, "All findings" -> everything).
- centre: timeline map, X = time (window printed above the canvas), Y = lanes
  (vector per LogonSession, or kind family: network / files / services / registry /
  processes / identities). 4 stacked canvas tiles (a canvas holds <= 256 strokes).
  drag = pan, wheel = zoom (min window 1 s), hover = show, click = select,
  finding nodes carry a red halo, the selected node a white ring, hard edges solid,
  soft edges dashed.
- right: inspector — kind, label, key, lane, finding (if any), and hover preview.

Verified on `szechuan.forse` (63 060 entities, 85 976 edges, 170 141 facts, 37 findings):
startup ~2 s; "All findings" -> 39 nodes / 42 edges; focusing a finding -> 86 nodes / 105 edges
(its nodes + one hop of context); click on a node selects it (inspector shows
"Host / CITADEL-DC01.C137.local / host:citadel-dc01.c137.local / lane ...").

Build notes (Linux): wgpu-native v29 headers in `/usr/local/include/webgpu/` and
`libwgpu_native.so` in `/usr/local/lib/` (+ `ldconfig`); the ui C sources refuse includes
outside their package root, so a BLOOD_CC `-I` wrapper does not work.

Core additions needed by the UI: normalize now emits entities/edges for 4720 (User +
`created_account`) and 1102/104 (Log + `cleared_log`) so those findings have graph anchors.

## Memory parser (done after the round)

`core/mem.blood`: raw Windows memory dumps (winpmem `.mem`, detected as `mem_raw`;
crash dumps PAGEDU64 / LiEM / hiberfil signatures remain separate formats).

- EPROCESS pool-scan: pooltag `Proc` candidates validated by PID, printable
  ImageFileName, plausible FILETIME CreateTime, and PML4 self-map signature
  (PML4[0x1ED] must point back at the DTB page) — then deduplicated and confirmed
  through ActiveProcessLinks (Blink->Flink connectivity).
- Offsets for build 14393 (verified against the volatility3 oracle):
  UniqueProcessId +0x2E0, InheritedFromUniqueProcessId +0x3D0, ActiveProcessLinks
  +0x2E8, ImageFileName +0x438, PEB +0x3E8, DTB (KPROCESS+0x28).
- CommandLine: DirectoryTableBase -> virtual address translation (PML4/PDPT/PD/PT,
  2 MiB and 1 GiB pages) -> PEB -> ProcessParameters -> UNICODE_STRING.
- netscan-lite: pool tags `UdpA`/`TcpE` -> `mem.win.netscan` (proto, ports, state);
  IP addresses are not emitted yet (unreliable _LOCAL_ADDRESS chain from pool objects).
- Facts: `mem.win.pslist` (pid, ppid, image, created_ns, exited, offset locator),
  `mem.win.cmdline`, `mem.win.netscan`. CLI: `forse mem <case> <dump>`;
  `forse analyze` builds Process/Endpoint entities; rule `corr.mem_suspicious_cmdline`
  (powershell -enc/-w hidden/iex/FromBase64String).
- Verification vs oracle on citadeldc01.mem (Server 2016, 2 GB): 41 processes found
  vs 40 in volatility3 pslist, 1:1 by name (terminated via ExitTime); cmdlines match
  (csrss/wininit/smss/...). 15 rules total.

## LNK parser (done after the round)

`core/lnk.blood` — Windows Shell LNK ([MS-SHLLINK]): header (LinkFlags, FileAttr,
3×FILETIME, FileSize), LinkTargetIDList skip, LinkInfo (VolumeID + LocalBasePath),
StringData (NAME/RELATIVE_PATH/WORKING_DIR/COMMAND_LINE_ARGUMENTS/ICON_LOCATION,
IsUnicode), ExtraData scan (TrackerData MachineID). Fact `win.lnk.entry`
(target_path, args, relative_path, working_dir, icon, machine_id, times, file_size).
Detect: `.lnk` -> ShellLink. Unit-tested on a synthetic byte-exact .lnk.

## Netscan IPs, browser history, registry executed-programs (done)

- `mem.win.netscan` now carries IPv4 addresses: TCP/UDP endpoints per verified
  14393 layout (obj = tag+12, big-endian ports, State +0x6C enum; owner EPROCESS
  validated -> stale pool copies dropped; AF_INET filter so v6 fe80:: sockets are
  not misread as 254.x; address chain ptr->"Ipla"->pData->in_addr through page
  tables). Cross-checked with volatility3: ESTABLISHED 10.42.85.10:62613 ->
  203.78.103.109:443 (coreupdater.exe), DNS/KDC/netlogon listeners. Dedup:
  13137 raw scans -> 2544 unique endpoints.
- SQLite reader (`core/sqlite.blood`) + browser history parser (`core/browser.blood`):
  Chrome/Edge urls/visits/downloads -> `browser.url.visit` / `browser.download`;
  rule `corr.browser_executable_download` (T1105).
- Registry executed-programs: Shimcache (Win10 "10ts" variant + big-data `db`
  reassembly), UserAssist, Amcache -> File entities + executed_on/ran_on;
  rule `corr.shimcache_suspicious` (T1036). 17 rules total.

## Linux artifacts, VAD injections, Sigma rules (done)

- ext2/3/4 reader: superblock + group descriptors + extent-mapped files;
  `ingest_ext_image` carves /var/log (auth.log/secure/syslog) and /etc/passwd
  from raw images without an NTFS volume. Facts: linux.auth.event, linux.auth.ssh
  (user/ip/port/method/result), linux.passwd.entry (is_uid0_extra flag).
  Rules: corr.linux_ssh_bruteforce (T1110, medium), corr.linux_extra_uid0 (T1098,
  high), corr.linux_auth_accepted_from_new_ip (T1078, low). Verified on a
  mkfs.ext4 + debugfs-built image: 10 facts, 2 findings, 1:1 with source files.
- Memory VAD walk (offsets from the 14393 ISF: VadRoot @0x5D8, _MMVAD_SHORT
  VadFlags @+48 (Protection bits 3-7, PrivateMemory bit 15), VadFlags1 @+52
  (CommitCharge), protection idx 6 = PAGE_EXECUTE_READWRITE):
  mem.win.vad facts, `forse mem-vad`, rule corr.mem_injected_vad (T1055, high).
  Cross-checked with volatility3 malfind on citadeldc01.mem: processes match 1:1
  (13 candidates, 3 findings; whitelist keeps system processes clean).
- Sigma-compatible YAML rules: `forse rules <case> [--dir rules]` (--check mode
  validates a directory). rules/ ships 8 sigma-format rules; on EVTX-ATTACK-SAMPLES
  they cover 100% of the corr-rule findings and add service/RDP creations.
- HTML report: header severity/kind counters + sorted timeline table (200 rows).
