# FORSe real-corpus integration regression suite

Интеграционные регрессионные тесты FORSe на **реальных дампах** (не синтетика).
Каждый сценарий = отдельный кейс (`forse new/add/analyze/mem/rules`), метрики
собираются прямо из `case.db`, сверяются со снапшотами `snapshots/*.json`.

## Как гонять

```sh
tests/run_real.sh            # полный прогон (сборка + сценарии + сверка)
tests/run_real.sh --update   # заодно перегенерировать блок "metrics" в снапшотах
```

- Кейсы и временные образы создаются в `/tmp/forse-real-tests/` (в git не попадают).
- Прогресс пишется построчно в `/tmp/forse-real-tests/progress.log`
  (`<scenario> done <time>`). При обрыве повторный запуск **продолжает со
  следующего сценария** и пропускает уже сделанные (проверка по progress.log);
  фаза check выполняется всегда.
- Код выхода: 0 — все снапшоты зелёные, 1 — любое расхождение.

## Откуда данные

Корпус: `/srv/forse-corpus` (переменная `FORSE_CORPUS`), в git **не хранится**,
состав описан в `corpus/README.md` + `corpus/manifest.tsv`:

- `data/szechuan/unpacked/citadeldc01.mem` (2 GB) — память DC01 (Szechuan Sauce);
- `data/szechuan/unpacked/E01-DC01/20200918_0347_CDrive.E01` (2.5 GB, +E02) — диск DC01;
- `data/szechuan/unpacked/case001.pcap` (197 MB);
- `data/git/EVTX-ATTACK-SAMPLES/` — 7 evtx-сэмплов (список в `snapshots/inputs.json`);
- `data/dc/ntfs1-gen2.E01` (36 MB) — NPS-2009 NTFS-образ;
- linux-ext4 — образ собирается на лету (`mkfs.ext4` + `debugfs`) из fixtures
  прямо в `run_real.sh`, корпус не нужен.

## Сценарии и снапшоты

### szechuan-mem → snapshots/mem.json
`forse mem` + `forse mem-vad` + `forse analyze` на `citadeldc01.mem`.
Проверяет: 41 процесс; 2544 netscan-факта (IPv4, dedup); 5103 VAD-фактов;
C2-поток coreupdater `10.42.85.10:62613 → 203.78.103.109:443 ESTABLISHED`;
DNS-слушатель `127.0.0.1:53`; ≥12 malfind-кандидатов (private RWX + commit>0);
ровно 3 находки `corr.mem_injected_vad` с pid {1292, 3472, 3724}.

### szechuan-e01 → snapshots/e01.json
`forse add` (NTFS + evtx + hives + USN + LNK) + `analyze` + `rules` на диске DC01.
Проверяет: total facts 97720 (±5%); win.evtx.4624 = 2540 (±5%); win.usn.file
11564 (±1%); win.lnk.entry ≥ 20; 398 сервисов из SYSTEM-hive; находка
`corr.usn_service_link` с coreupdater.exe. **Известные расхождения с ожиданием —
см. "Known parser issues" ниже** (shimcache = 0, run-key coreupdate = 0).

### sigma-oracle → snapshots/sigma.json + snapshots/inputs.json
7 файлов из EVTX-ATTACK-SAMPLES (см. `inputs.json`): bloodhound (Discovery),
4732-админ (Persistence), 1102-log-cleared (Defense Evasion) + 4 файла с 4624.
`add` + `analyze` + `rules`. Проверяет: 155 evtx-фактов; corr-находки = 3
(`corr.log_cleared`, 2× `corr.local_admin_add`); sigma-находки = 3
(`sigma_clear_security_log`, `sigma_new_local_admin`, `sigma_rdp_login`).

Дополнительно сценарий проверяет Ф5-экспорт и serve (см. `export-case`,
`serve`, `mark`/`marks` в корневом README): CASE-JSON экспорт кейса валиден,
marks попадают в `case.json` и HTML-отчёт, HTTP API на 127.0.0.1 отдаёт
`/`, `/api/findings`, `/api/facts`, `/api/entities`, `/api/graph`,
`/api/evidence` (сетевые вызовы — вне blood test, руками/curl).

### linux-ext4 → snapshots/linux.json
Образ 48 MB собирается в `/tmp/forse-real-tests/linux-ext4.img`:
`/var/log/auth.log` (5 Failed password с 5 разных IP + 1 Accepted с нового IP)
и `/etc/passwd` с лишним uid=0 (`toor`). Проверяет: linux.auth.ssh = 6;
linux.passwd.entry = 4; bruteforce (medium) ≥ 1; extra_uid0 (high) = 1.

### pcap-case001 → snapshots/pcap.json
`forse add` + `analyze` на `case001.pcap`. Проверяет: net.flow ≥ 15000
(фактически 17060); net.dns ≥ 300 (376). TLS SNI: в этом захвате
`pcap.tls.client_hello` не выдаёт фактов (см. known issues), поэтому SNI-check
пока зафиксирован как exact 0 с описанием.

### dc-ntfs → snapshots/dcntfs.json`forse add` + `analyze` на `ntfs1-gen2.E01`. **Known limitation**: образ —
партиция-без-раздела (NTFS VBR прямо в LBA 0, MBR нет), а `image_partitions()`
умеет только MBR/GPT → 0 вырезанных файлов, 0 фактов; coverage содержит
`no readable NTFS volume`. Снапшот пинит текущее поведение как regression-барьер.

## Снапшоты

### kitchen-sink → snapshots/kitchen-sink.json
Один кейс на **три хоста** со **всеми типами артефактов** и полным пайплайном:
- `CITADEL-DC01` (Windows Server 2016): E01-диск (`E01-DC01/...CDrive.E01`, сегмент
  E02 подхватывается автоматически), память `citadeldc01.mem` (`mem` + `mem-vad`),
  `case001.pcap`, `autorunsc-citadel-dc01.csv` (Sysinternals Autorunsc, UTF-16
  CSV — парсер `core/autoruns.blood`), `citadel-dco1-pagefile.sys` (регистрируется
  как evidence, формат pe; парсинга pagefile нет — достаточно регистрации);
- `DESKTOP-SDN1RPT` (Windows 10): E01-диск (+E02..E04 сегменты) и память
  `DESKTOP-SDN1RPT.mem` (`mem` + `mem-vad`);
- `LINUX-BOX`: ext4-образ, собирается на лету (`mkfs.ext4` + `debugfs`) —
  `auth.log` (9 Failed password с 2 IP + 1 Accepted с нового IP), `secure`,
  `messages`, `/etc/passwd` с лишним uid=0 (`toor`).

Полный прогон: `add` всего, `mem`/`mem-vad` обеих памятей, `analyze`,
`rules --dir rules` (sigma), `report -o` (HTML в кейсе), `timeline`, `graph json`.
Проверяет: ≥6 разных форматов evidence; ровно 3 хоста в evidence; total facts
≥ 150 000; evtx/usn/lnk/pcap/mem/linux/autoruns факты; находки **от всех трёх
хостов** (coreupdate → CITADEL-DC01, mem_injected_vad, linux bruteforce/uid0 →
LINUX-BOX, ≥1 находка DESKTOP-SDN1RPT); ≥1 sigma-находка;
`corr.autoruns_suspicious` для `ad_driver.sys` из appdata\local\temp;
vectors > 0; валидный graph.json с узлами; report.html содержит Timeline и Findings.

## Снапшоты

JSON: `{"scenario", "checks": {...}, "metrics": {...последний сбор...}}`.
Проверяются **свежесобранные** метрики (не блок `metrics`), блок `metrics`
хранится для справки/диффа. Правила: `exact`, `gte`, `lte`, `approx_pct` (±%).
`--update` обновляет только блок `metrics`; чтобы изменить ожидания — правь
`checks` руками (осознанно).

## Fixed issues (найдены этим сьютом, починены в core)

1. **shimcache-трап** (`filetime_to_unix_ns` integer_overflow на мусорном
   FILETIME из AppCompatCache) — починен: плausible-окно 1970..2100, вне окна
   -> 0 вместо трапа. Снапшот `e01.json` обновлён: shimcache = 140 фактов,
   run-key находка `coreupdate` >= 1.
2. **Партиция-без-MBR** — починен: `image_partitions` при секторе 0 с VBR
   ('NTFS    ' на +3) возвращает один том с lba=0. ntfs1-gen2.E01 открывается
   (ntfs_volumes=1). Файлов под карвинг (evtx/hives/prefetch/lnk) в этом
   образе нет — 0 фактов легитимно.
3. **TLS SNI**: `pcap.tls.client_hello` факты не создаются на case001.pcap,
   хотя парсер SNI в `core/pcap.blood` есть; требует разбора (вне скоупа).

Также при прогонах наблюдается `blood trap: integer_overflow` в
`filetime_to_unix_ns` (то же место, что и п.1) — см. логи в
`/tmp/forse-real-tests/*.log`.

Также при прогонах `blood trap: integer_overflow` больше не наблюдается (фикс п.1).
