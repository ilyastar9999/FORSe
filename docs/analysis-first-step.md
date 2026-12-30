# Как FORSe анализирует: итоговое решение первого шага (Ф0–Ф1)

Это ответ на вопрос «что, куда и в каком порядке делает каждый компонент». Документ —
рабочая инструкция для кода Ф0–Ф1 и для того, как читать результат. Спека §5 остаётся
источником правды по модели; здесь — сквозной маршрут одного кейса от файла до находки.

## 1. Границы первого шага

**Делает (Ф0–Ф1, Windows-ядро):** приём файлов (sha256, формат, кейс) → роутинг в парсер →
факты с evidence-указателями → сущности и жёсткие рёбра (нормализация) → YAML-корреляции и
Sigma/YARA → находки → векторы → проекции для CLI (позже — UI Ф2).

**Не делает:** Linux/macOS-артефакты, прошивки, почту, браузеры (Ф3); глубокую память
(handles, инъекции, VAD-карта) и ФС кроме NTFS (Ф4); GUI (Ф2); WASM-плагины (Ф5).

## 2. Конвейер: 7 стадий, один поток данных

```
 stage         модуль                         вход                     выход (в БД кейса)
 ────────────────────────────────────────────────────────────────────────────────────────────────
 1 admit       forse-core::case               путь к файлу             evidence, coverage
 2 detect      forse-core::detect             первые байты файла       тег format
 3 route       forse-parse::registry          evidence.format          parser id (+probe)
 4 parse       forse-parse::win::* / net::*   байты доказательства     facts (stream, ключ → UNIQUE)
 5 normalize   forse-correlate::resolve       facts                    entities, hard edges
 6 correlate   forse-correlate::rules         facts, entities, edges   soft edges, findings, warnings
 7 project     forse-core::views / CLI / UI   БД                       timeline / graph / таблицы
```

Главное правило: **стадии 1–4 для каждого доказательства независимы и параллельны**
(rayon: доказательство — единица работы; внутри — запись/чанк). Стадии 5–6 работают по
фактам и идемпотентны: повторный прогон не плодит строк. Стадия 7 ничего не пишет.

## 3. Стадия 1–2. Приём и детекция (Ф0 — уже реализовано, `crates/forse-core`)

Что происходит с каждым файлом по команде `forse add case.forse <путь…>` (или drag&drop в UI):

1. Обход файлов (рекурсивно; `.part` — пропуск; симлинки не разыменовываются).
2. `sha256` потоком (буфер 1 МиБ) + размер.
3. Если `sha256` уже есть в `evidence` → **skip** («already in case»). Это резюмируемость:
   добавили файл, перезапустили, добавили снова — дублей нет.
4. Детект формата каскадом: сигнатуры (EVTX=«ElfFile\0», regf, pcap/pcapng, EVF E01, ZIP,
   SQLite, MZ/ELF, LiME «EMiL», crash dump «PAGEDU64», «hibr», «FILE» MFT, prefetch «MAM\x04»/SCCA,
   7z, gzip) → расширение → крейт `infer` → `unknown`.
5. Запись: `evidence(id, sha256, size, path, format, host_hint, added_at, status='registered')`
   и `coverage(evidence_id, 'admit@0.1.0', 'ok', 'format=evtx (by signature)')`.
6. Ничего не копируется и не распаковывается: кейс хранит путь + хэш; `blobs/` — только для
   выгруженного/карвленного по требованию.

Кейс — папка `X.forse/`: `case.duckdb`, `manifest.json`, `blobs/`, `lock`. Открытие кейса
берёт advisory-lock (один писатель); второй процесс получает `CaseError::Locked`.

## 4. Стадия 3–4. Роутинг и парсинг: кто какие факты рождает (Ф1)

Диспетчер: `format → parser.probe(head, meta) → score → победитель` (фиксированный порядок
при равных score). Парсер — native trait:

```rust
trait Parser {
    fn id(&self) -> &str;                                   // "win.evtx@0.1.0"
    fn probe(&self, head: &[u8], meta: &EvidenceMeta) -> f32;
    fn parse(&self, ev: &EvidenceReader, out: &mut dyn FactSink) -> Result<ParseStats>;
}
```

| format (detect) | парсер | kind фактов | ключевые поля attrs (общие: host, account, sid, logon_id, process{pid,ppid,guid,image,cmdline}, hash, path, ip, port) |
|---|---|---|---|
| `evtx` | `win.evtx@0.1.0` (крейт `evtx`) | `win.evtx.<event_id>` (`win.evtx.record` для незнакомых) | event_id, channel, computer, time; для 4624: target_user, target_sid, logon_id, logon_type, ip, workstation; для 4688/Sysmon 1: image, cmdline, pid, ppid, hashes, subject_sid, subject_logon_id; для 7045: service_name, image_path, service_type, start_type; для 5156: pid, src/dst ip:port, protocol |
| `registry_hive` | `win.reg@0.1.0` (`notatin`; или `sootmark-registry`) | `win.reg.run_key`, `win.reg.service`, `win.reg.amcache_entry`, `win.reg.shimcache_entry`, `win.reg.userassist`, `win.reg.usb`, `win.reg.rdp_history`, `win.reg.account` | key_path, value_name, value_data, last_write, hive, entry fields |
| `ewf` / raw-диск с NTFS | `win.ntfs@0.1.0` (`ewf`/`ntfs-core`/`mft`/`usn-journal-rs`) | `win.mft.entry`, `win.usn.record` | record_no, parent_ref, name, is_dir, is_deleted, size, si_time_ns (4 метки SI), fn_time_ns (4 метки FN), volume |
| `prefetch` | `win.prefetch@0.1.0` (`frnsc-prefetch`) | `win.prefetch.entry` | exe, run_count, last_run_ns, files, volumes |
| `lnk` (позже Ф3) | `win.lnk@0.1.0` | `win.lnk.entry` | target_path, args, times, machine |
| `pcap`/`pcapng` | `net.pcap@0.1.0` (`pcap-file`, `etherparse`, `tls-parser`) | `net.flow`, `net.dns`, `net.http.req`, `net.tls.client_hello` | flow: src/dst ip:port, proto, bytes, packets, duration_ns; dns: query, answers; http: method, host, uri, ua; tls: sni, ja4 |
| `lime`/`crash_dump`/`hiberfil`/raw mem | `mem.win@0.1.0` (`mem4n6` + ISF) | `mem.win.pslist`, `mem.win.cmdline`, `mem.win.netscan` | pid, ppid, image, create_ns, exit_ns; cmdline; proto, local ip:port, remote ip:port, state, pid |

**Правила парсера (контракт):**
- Каждая запись → `EvidenceRef` с точным офсетом/локатором: `ev:sha256:<ev>/off=0x…:len=0x…#<decoder>@<locator>`
  (например `#evtx.record@118`, `#mft.record@118432`, `#pcap.flow@uid=C7f1`, `#mem.win.pslist@pid=4832`).
  Офсет — байтовый в **исходном файле** (для E01-контейнера — смещение в логическом образе
  контейнера, которое VFS умеет пересчитать в чанк E01; URI остаётся строкой).
- `time_ns` — UTC наносекунды; `time_basis=Source` (для MFT — `FileMftSi`/`FileMftFn`).
- `plugin = "имя@версия"` → факт воспроизводим.
- Ключ факта `key = sha256(evidence_sha || locator || kind || plugin@ver)` → вставка `UNIQUE`,
  повторный прогон = no-op.
- Ошибка одной записи (битый чанк, неожиданное поле) → `coverage(evidence_id, plugin, 'error', деталь)`
  + счётчик в `ParseStats`; файл при этом продолжает разбираться.
- Парсер не паникует (fuzz-цели в `tests/`), не пишет в БД напрямую, не рисует в UI.
- Батчинг: факты копятся по 5–10 тыс. и вставляются через DuckDB appender (columnar,
  ~11× быстрее построчных insert — замер Issen).

**Порядок вставки/идентичности:** `facts.key UNIQUE`; `actor`/`target` в Ф0–Ф1 остаются NULL
в колонках, ключи сущностей лежат в `attrs._actor_key`/`_target_key` до стадии normalize,
которая резолвит их в `entities.id` и заполняет колонки (одним проходом).

## 5. Стадия 5. Нормализация: факт → сущности → жёсткие рёбра

Нормализатор (`forse-correlate::resolve`) — детерминированный набор функций «факт → сущности
+ рёбра». Он видит только факты и **не обращается к сырым байтам**. Жёсткое ребро (Hard)
строится только по точному идентификатору; всё остальное — Soft(score) или остаётся фактом.

| факт | сущности (upsert по key) | рёбра | Hard? |
|---|---|---|---|
| 4624 (type 2/3/10) | `User` (sid:…; fallback acct:host:name), `LogonSession` (logon:host:id:type), `Host` (host:name), `ip:<ip>` если есть ip | `logon` User→LogonSession; `session_on` LogonSession→Host; `from_ip` LogonSession→ip | Hard (все три — по полям события) |
| 4688 (Security) | `Process` (proc:host:pid:start_time≈time_ns), parent `Process` (proc:host:ppid:?) | `spawned` parent→child | **Soft(0.8)**: pid.ppid без даты рождения родителя; если рядом (≤2 c) есть Sysmon 1 с ProcessGuid и ParentProcessGuid для тех же pid — Hard |
| Sysmon 1 | `Process` (procguid:…), parent (procguid:…) | `spawned` | Hard (по GUID) |
| 7045 / 4697 | `Service` (svc:host:name), `File`-кандидат (path:host:imagepath) | `service_image` Service→path; `created_service` Process→Service | service_image — Hard (имя), created_service — Soft(0.7), усиливается до Hard, если в окне ±120 c есть 4688 с `sc.exe`/`services.exe` в одном logon_id |
| 4698 / TaskScheduler 106 | `Task` (task:host:name) | `scheduled` Process→Task | Soft(0.7) по окну/родителю |
| 5156/5157 или Sysmon 3 | `Endpoint` (ip:<dst>:<port>) | `connected` Process→Endpoint | Hard: pid + время + 5-tuple (Sysmon 3 даёт ProcessGuid — точнее) |
| Sysmon 11 / FileCreate | `File` (path:host:path) | `wrote` Process→File | Hard (ProcessGuid + path) |
| Sysmon 13 / set value | `RegistryKey` (reg:host:hive:key) | `set_value` Process→RegistryKey | Hard |
| Sysmon 10 (lsass access) | — | `accessed_process` Process→Process(mask) | Hard (GUID) |
| 1102 / 104 | — | — (только факт; ловит правило) | — |
| MFT entry | `File` (path:host:path; record_no в attrs) | — (ребра дают Sysmon/4688) | — |
| USN record | `File` (path) | `usn_change` File→… (мета) | — |
| Registry Run/Service/Amcache… | `RegistryKey`/`Service`/`File` | — | — |
| pcap flow | `Endpoint` src/dst, `Flow` (flow:evsha:uid) | `flow_src`/`flow_dst` Flow→Endpoint | Hard |
| pcap dns | `Domain` | `resolved` Domain→ip (из answers) | Soft(0.6) (DNS-ответ ≠ соединение) |
| mem pslist | `Process` (proc:host:pid:create_time) | `spawned` (по ppid+времени, если совпал) | Soft(0.75) |
| mem netscan | `Endpoint` | `connected` Process→Endpoint | Hard (pid + 5-tuple + состояние) |

**Сшивка между источниками (та же сущность = тот же key):** процесс из EVTX и из памяти
склеивается по `proc:host:pid:start_time` (время рождения из памяти ≈ из 4688; допуск ±1 с →
Soft, идентичность — key определяется по времени из памяти как «эталон»); IP из pcap-флоу и
netscan — по `ip:`; файл из Sysmon (hash) и MFT (path) — по пути (`path:`), а `file:<sha>`
добавляется, когда хеш известен. Сущность одна; у неё может быть несколько ключей-алиасов —
таблица `entity_aliases(alias_key, entity_id)` (добавляется в схему Ф1).

## 6. Стадия 6. Корреляция: правила и находки

Правила — данные (YAML), движок один. Правило = набор `match`-клауз с переменными, `within`,
`severity`, `attack`, `emit` (finding / soft edge). Пример:

```yaml
id: correlation.lolrmm.c2
title: "RMM-бинарник из пользовательской папки с внешним C2"
severity: critical
attack: [T1219, T1543.003]
within: 15m
match:
  - var: p
    entity: Process
    filter: { image.under: 'c:\programdata', image.under_not: 'c:\program files' }
  - var: c
    edge: connected
    from: p
    filter: { port: 7070 }
```

**Стартовый набор правил Ф1 (12):**

| id | суть | severity |
|---|---|---|
| `correlation.logon10_then_spawn` | 4624 type 10 (RDP) → 4688/System 1 в том же logon_id | — (связь, не находка) |
| `correlation.service_after_file_drop` | файл создан (MFT/Sysmon 11) → через ≤120 c 7045 с тем же ImagePath | high |
| `correlation.lolrmm.c2` | процесс в ProgramData/AppData/Temp/Public и исходящее соединение во внешнюю сеть | critical |
| `correlation.runkey_new_binary` | SetValue в Run/RunOnce, значение — недавно созданный бинарь | high |
| `correlation.task_new_binary` | 4698/106 + недавний файл | medium |
| `correlation.lsass_access` | Sysmon 10 с mask 0x1010/0x1410/0x1438/0x143A и target lsass.exe | critical |
| `correlation.log_cleared` | 1102 / System 104 | high |
| `correlation.bruteforce_logon` | ≥5 × 4625 с одного ip/по одному аккаунту за 5 мин (+ последующий 4624) | medium → high при успехе |
| `correlation.lateral_type3_service` | 4624 type 3 с внутреннего ip → 7045/5140/файл в окне ≤5 мин | high |
| `correlation.persistence_stack` | ≥2 из {run key, service, task, wmi} за ≤10 мин | high |
| `correlation.office_spawns_shell` | winword/excel → powershell/cmd/wscript | medium |
| `correlation.file_born_before_install` | MFT FN-дата файла раньше даты установки ОС (реестр) | high |

Плюс **Sigma** (компилированные правила на фактах `win.evtx.*`: маппинг `Channel/EventID`
и полей через таблицу соответствий; эталон — Hayabusa/Chainsaw по покрытию event id) и
**YARA-X** по файлам (Ф1 — базовая интеграция; скан содержимого по требованию).

Каждая находка: `{severity, title, attack[], rule, facts[], edges[], t_ns}`. Ребро без
`rule`/`support` не показывается никогда; находка без фактов не создаётся.

## 7. Стадия 6б. Векторы (дорожки карты)

Вектор — связная компонента графа по сессии. Алгоритм:
1. Семена: `LogonSession` (консоль type 2, RDP type 10, network type 3, service type 5).
2. Приклеиваем процессы: 4688/Sysmon 1 с `subject_logon_id` или subject SID = principal сессии,
   плюс всех потомков (spawned). Свойства процесса из памяти склеиваются по key.
3. Приклеиваем объекты: endpoints (connected), файлы (wrote), сервисы/задачи (created_service,
   scheduled), ключи (set_value), а также `Flow` из pcap, если endpoint совпал с сетевым
   соединением процесса (Hard по ip:port+времени).
4. Слияние: если процесс одного вектора — родитель процесса другого (spawned Hard), вектора
   сливаются. Сервис, созданный процессом вектора и запущенный позже, даёт процесс в том же
   векторе (по 7045+4688 с `services.exe`/имени сервиса).
5. Невекторизованный остаток (факты без сессии) — «фон»: показывается только в таблицах.

Хранение: `vectors(id, label, host_id, principal_key, first_ns, last_ns)`,
`vector_entities(vector_id, entity_id)` (материализуется в конце analyze; пересчёт при
инкрементальном add — по затронутым сущностям).

## 8. Стадия 7. Проекции (что читают CLI/UI)

DuckDB-вьюхи (создаются в `init_schema` после таблиц):
- `v_timeline` — `facts` с `time_basis in ('source','file_mft_si','file_mft_fn','derived')`
  и `time_ns is not null`, порядок `time_ns`;
- `v_edges_labelled` — edges ⋈ entities (label kind/key);
- `v_findings` — findings с раскрытыми фактами;
- `v_coverage` — evidence ⋈ coverage (что не прочитано/ошибки).

| запрос | что отдаёт |
|---|---|
| `forse status` | манифест, счётчики, список evidence |
| `forse facts --kind K --limit N` | таблица фактов (id, kind, time, plugin, confidence, locator) |
| `forse timeline --host H` (Ф1) | хронология v_timeline |
| `forse graph --format json` (Ф1) | узлы (entities) + рёбра (edges c support) — для отладки/будущей карты |
| `forse report` (Ф3) | HTML-отчёт: находки, цепочки, ссылки evidence |

## 9. Сквозной пример (иллюстративно; числа уточним на реальном кейсе)

Кейс Szechuan Sauce case001 (`DC01` + `DESKTOP-SDN1RPT`): 2 диска E01, 2 дампа памяти,
pagefile, pcap, коллекция autorunsc.

```
forse add szechuan.forse /srv/forse-corpus/data/szechuan
#  evidence:
#   1  E01 4.8G  -> ntfs (MFT, USN, hives: SYSTEM/SOFTWARE/SAM/SECURITY/NTUSER.DAT)
#   2  mem 561M  -> mem.win (pslist, cmdline, netscan)
#   3  pcap 151M -> net.pcap (flows, dns, http, tls)
#   4  evtx     -> win.evtx (Security/System/Sysmon/...)
```

Факт (пример строки):
```
kind=win.evtx.4624  plugin=win.evtx@0.1.0  time_basis=source
evidence=ev:sha256:<Safety.evtx>/off=0x3d110:len=0x8a0#evtx.record@91204
attrs={ event_id:4624, channel:"Security", computer:"DC01", logon_type:10,
        target_user:"svc_backup", target_sid:"S-1-5-21-…", logon_id:"0x8f3a1",
        ip:"10.20.5.44", workstation:"WIN-RUNBOOK" }
```
→ нормализация: `User(sid:…)`, `LogonSession(logon:dc01:0x8f3a1:10)`, `Host(host:dc01)`,
`ip:10.20.5.44`; рёбра `logon`, `session_on`, `from_ip` (все Hard).

Цепочка дальше (те же ключи):
`4688` (powershell.exe, `subject_logon_id=0x8f3a1`) → `Process(proc:dc01:3312:…)` edge `spawned` (Soft→Hard после Sysmon 1);
`sc.exe create SupportSvc` → `7045` (ImagePath …\AnyDesk.exe) → `Service(svc:dc01:supportsvc)` edge `created_service` (Soft 0.7), `service_image` (Hard);
`5156` (pid 3312/4832 → 194.36.28.117:7070) → `Endpoint(ip:194.36.28.117:7070)` edge `connected` (Hard);
`pcap flow` c7f1 (10.20.5.14:49732 → 194.36.28.117:7070) → `Flow(flow:…:C7f1)` + `connected` процесс→endpoint (Hard по ip:port+времени),
`net.tls.client_hello` (SNI relay-2.anydesk.com) → `Domain`;
`pcap` обрыв: то же соединение подтверждено в памяти (`mem.win.netscan` вместо «5156» на DC01, если его нет).

→ правило `correlation.lolrmm.c2` / `service_after_file_drop` → finding:
```
[critical] LOLRMM: RMM-бинарник из пользовательской папки с внешним C2   T1219 T1543.003
  AnyDesk.exe в C:\ProgramData\Temp\Support (не Program Files) — 7045@118, MFT#118432
  → 194.36.28.117:7070 (flow C7f1, netscan pid 4832) → relay-2.anydesk.com
  support: facts[f1..f7] edges[e1..e5]  rule: correlation.lolrmm.c2
```

Ячейка графа для клика: `ev:sha256:<memdump>/off=0x1a2c4:len=0x100 #mem.win.netscan@pid=4832`
→ hex-вьюер открывает байты, декодер показывает разобранную структуру.

## 10. Приёмка Ф0–Ф1 (чем проверяем)

- Ф0 (сделано): `forse new/add/status/facts`, идемпотентность, лок, детект формата, тесты.
- Ф1: фикстура EVTX (реальная запись 4624 из EVTX-ATTACK-SAMPLES) → факт с точными
  `attrs` и `evidence_ref`, офсет указывает на запись; нормализация → 3 сущности/3 ребра;
  правило срабатывает/не срабатывает детерминированно; два прогона → одинаковые выгрузки;
  Szechuan: ≥5 источников, ≥10 находок; время прогона в таблице §7 спеки.

## 11. Что меняется относительно спеки

- Добавляется таблица `entity_aliases(alias_key TEXT, entity_id UBIGINT)` (сшивка ключей
  одной сущности) и `vectors`/`vector_entities` (материализация векторов) — описать в спеке
  при ближайшем обновлении.
- В Ф0 `facts.actor/target` заполняются NULL; ключи сущностей — в `attrs._actor_key/_target_key`,
  нормализатор резолвит их в `entities.id` в Ф1.
