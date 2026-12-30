# FORSe — дизайн-спецификация

**Дата:** 2026-12-29 (обновлено 2026-12-30: язык проекта — Blood)
**Статус:** черновик на утверждение (после builder-check)
**Проект:** `~/Projects/FORSe` (Blood workspace: `core` + `cli`; Rust-каркас Ф0 убран в `attic/rust/`)

---

## 0.1. Смена языка: Blood (решение владельца, 2026-12-30)

Владелец выбрал язык **Blood** (https://blood-lang.org, v0.0.26, MIT, early pre-alpha,
self-hosting компилятор в `anomalyco/blood`, устанавливается `install.sh` в `~/.blood`).
Этот раздел главнее любых упоминаний Rust/crate/DuckDB/egui ниже по тексту:

| было (Rust-план) | стало (Blood) |
|---|---|
| Rust workspace crates | Blood workspace: `core` (пакет `forse.core`), `cli` (пакет `forse.cli`, entry `forse.cli.main`) |
| DuckDB (кейс) | **SQLite** через пакеты `sql` + `sql.sqlite` (движок `bsqlite`, написан на Blood); файл кейса `case.db`; массивы (attack/facts/edges/support) — JSON-текст, не SQL-массивы |
| крейты `evtx`, `mft`, `ntfs-core`, `notatin`, `pcap-file`, `mem4n6`, … | готовых DFIR-библиотек на Blood нет → **парсеры пишем сами на Blood** (референсы: Volatility 3, libyal, MS-документация, спецификации форматов). Это и есть «своё ядро» |
| egui/eframe/wgpu | родной **`pkg/ui`** Blood (GPU-окна; Linux: Clang 19+, Vulkan-драйвер, `wgpu-native` v29 в `/usr/local`, dev-пакеты Wayland/XCB/xkbcommon/FreeType/HarfBuzz/Fontconfig) |
| rayon | `std.tasks` (scope/fork/race, `std.sync.*`) |
| serde_json | `std.json` (`@derive(std.Json)`) |
| sha2 | `std.crypto.Sha256` (есть; pre-alpha, не аудирован — для evidence-хешей ок, не для криптозащиты) |
| wasmtime (WASM-плагины, Ф5) | отложено; модель плагинов Ф5 пересмотреть под Blood |
| GitHub Actions ubuntu+windows | `ubuntu-latest`: `blood check && blood test && blood build forse.cli.main`; Windows-таргет Blood экспериментальный → Ф2-проверка GUI в Windows-VM, CI-windows позже |

Язык-факт: `let` изменяемый по умолчанию (`let mut` нет), методы — `pub fn Type.name(x: Type, …)`,
тесты без `needs` (`provide { std.sys.Host } { … }`), `std.os.args()[0]` — это **первый
пользовательский аргумент** (имени программы в массиве нет), `?` требует закрыть linear
(Fd/TempDir) через `defer … close_quiet(move fd)`.

Уже сделано в Ф0 на Blood (проверено `blood check` + `blood test`, 12 тестов):
`core/evidence.blood` (EvidenceRef URI parse/format, `fact_key`), `core/model.blood`
(TimeBasis/Confidence/Severity), `core/detect.blood` (сигнатуры форматов + расширение),
`core/case.blood` (SQLite-схема, evidence/coverage/факты, manifest.json, sha256_file
чанками 1 МиБ, walk_files, лок кейса), `cli/main.blood` (`new/add/status/facts/version`).

---

## 0. Назначение и зачем

FORSe — локальный нативный инструмент для цифровой криминалистики (DFIR): одно окно, в
которое сбрасываются любые материалы по инциденту (образ диска, дамп памяти, трафик,
логи Windows/Linux, коллекции live-response, прошивки, почта, браузерные профили), и
на выходе получается **карта происшествия**: кто что делал, какими сессиями (векторами),
с какой целью и на основании каких байт.

Зачем: существующие инструменты делят работу на пять несовместимых инструментов
(Autopsy — диски, Volatility/MemProcFS — память, Zeek/Suricata — сеть, Hayabusa/Chainsaw —
логи, Dissect/plaso — парсинг), каждый со своим форматом результата, и ни один не даёт
одного интерактивного представления «факт → связь → сырые данные». Автоматические
«движки» в Rust уже появились (Issen, Sootmark), но у них нет GUI и интерактивного графа.
FORSe занимает ровно эту нишу: **нативный GUI + timeline-граф с векторами + каждый факт
кликается в исходные байты**.

## 1. Цели, не-цели, анти-цели

**Цели**
- Один кейс = папка с доказательствами + один файл БД кейса; всё добавляется перетаскиванием.
- Автоматическое определение формата и «связывание» доказательств с одним хостом.
- Быстро: метаданные читаются параллельно и лениво; контент — по требованию.
- Главный экран — **обозреватель артефактов кейса** («всё ли на месте, что нашли») с
  большой кнопкой **«Открыть граф»**, открывающей timeline-граф со всеми данными кейса.
- Каждое ребро/факт в графе открывается в исходных байтах (hex + структурный просмотр).
- Плагины: детекторы/парсеры обязательны; плагин не рисует в UI, а пишет факты.
- Воспроизводимость: одинаковые доказательства + версии плагинов + правила → одинаковый результат.
- Open source, лицензия MIT OR Apache-2.0.

**Не-цели (на MVP и обозримое будущее)**
- Не заменять EDR/SIEM и не работать в реальном времени.
- Не быть коммерческим «всё-в-одном» уровня AXIOM (мобильные, облачные API-сборщики — позже).
- Не поддерживать запись/изменение образов; только чтение.
- Не требовать интернета; офлайн; никаких LLM в основном контуре.

**Анти-цели (что будет считаться провалом, даже если формально работает)**
- Показать граф/связь, за которой нельзя увидеть байты-источник.
- Связь без объяснения (нет правила/фактов) или «жёсткая» связь на догадке.
- Медленный инжест «всё вперёд» как у Autopsy; обязательная индексация полного текста.
- Webview/Electron в UI; Python-зависимости в рантайме.
- Потеря результата при падении/добавлении источника (нет резюмируемости/идемпотентности).

## 2. Ограничения

- Язык: Rust-only в рантайме (один бинарь для CLI и GUI; допустимы C-крейты, но без внешних процессов).
- Платформы: Linux и Windows (Windows-кейсы — приоритет №1 по покрытию артефактов;
  кроссплатформенность самого приложения — Linux и Windows). macOS — не в MVP.
- UI: нативный, без webview (egui/eframe + wgpu).
- Лицензия: `MIT OR Apache-2.0` (двойная, стандарт Rust-экосистемы; совместима с обеими
  формулировками владельца). Зависимости только Apache-2.0/MIT/BSD-подобные; AGPL (MemProcFS)
  и GPL (Chainsaw) — не линкуем, только идеи/данные.
- Офлайн, без обязательных сервисов. Один пользователь на кейс (совместная работа — позже).
- Данные о законах РФ/иных юрисдикциях не являются предметом: инструмент аналитический.

## 3. Решения владельца (входные требования)

1. ОС: **Windows + Linux**, приоритет — Windows.
2. Продукт **open source**, лицензия MIT (или Apache-2.0) — ставим `MIT OR Apache-2.0`.
3. **Главный экран — обозреватель артефактов** (что закинуто, всё ли на месте, что
   найдено), с большой заметной кнопкой **«Открыть граф»**; граф — основной экран анализа,
   но не стартовый. Метафора графа — **timeline-граф** (X = время, дорожки = векторы).
4. Тестовый корпус: владелец может дать лабу/сценарий; дополнительные данные ищем в
   открытых DFIR-датасетах; владелец может зарегистрировать аккаунт, если нужно.

## 4. Рассмотренные подходы

| | Подход | Плюсы | Минусы | Вердикт |
|---|---|---|---|---|
| **A** | Свой движок на готовых Rust-крейтах (`evtx`, `mft`, `mem4n6`, `pcap-file`, `egui`…), свои: модель, хранилище, конвейер, коррелятор, граф, UI, плагин-рантайм | Полный контроль; своя entity-модель и граф; скорость; лицензии чистые; ничего не наследуем | Дольше старт (на 1–2 нед), надо писать каркас | **Выбран** |
| **B** | Обёртка вокруг Issen (его DuckDB/таймлайн) + свой граф/GUI сверху | Первый UI быстро | Его модель — плоский таймлайн, а не entity-graph; граф всё равно строить самим; зависимость от чужого темпа (v0.1.3) и формата БД | Отклонён; берём идеи (YAML-корреляции, coverage, resumable) |
| **C** | Оркестрация внешних CLI (Volatility/Hayabusa/Zeek/Chainsaw) | Быстро собрать | «Пять инструментов» и медленно — ровно то, что не нравится | Отклонён |

## 5. Архитектура

### 5.1. Workspace

```
~/Projects/FORSe
├─ crates/
│  ├─ forse-core        # модель: Fact/Entity/Edge/EvidenceRef, ID, время, ошибки; схема и доступ к кейсу (DuckDB)
│  ├─ forse-evidence    # приём доказательств: детект формата, контейнеры/тома/ФС (virtual FS), хеши, резюмируемость
│  ├─ forse-parse       # встроенные парсеры (по семьям: win-*, linux-*, net, mem, fs, firmware, mail, browser)
│  ├─ forse-correlate   # нормализация сущностей, YAML-правила, жёсткие/мягкие связи, векторы, находки (ATT&CK)
│  ├─ forse-plugin-api  # контракт плагинов (native trait + manifest; позже wasm)
│  ├─ forse-cli         # бинарь `forse`
│  └─ forse-ui          # бинарь `forse-desktop` (eframe/egui)
├─ docs/
├─ tests/fixtures/      # крошечные синтетические образцы для юнит-тестов
├─ corpus/              # скрипт скачивания публичных датасетов (не в git)
└─ Cargo.toml
```

**Зависимости — обязательные (старт):** `duckdb`, `rusqlite` (мелкие вложенные БД: браузеры, ESE-прокси), `rayon`,
`memmap2`, `serde`/`serde_json`, `blake3`/`sha2`, `infer`, `magika`, `egui`/`eframe` (wgpu),
`egui_tiles` или `egui_dock`, `egui_table`, `hxy-view`, `petgraph`, `evtx`, `mft`, `ntfs-core`,
`usn-journal-rs`, `notatin`, `sootmark-registry`, `frnsc-prefetch`, `pcap-file`, `etherparse`,
`tls-parser`, `yara-x`, `sigma-rust`, `mem4n6` (или его крейты), `memflow` (live), `ewf`,
`disk-forensic` (или свой оркестратор поверх крейтов), `infer`, `mail-parser` (фаза 3),
`backhand`/`ubifs`/`jeffers`/`binwalk` (фаза 3), `linux-audit-parser`, `systemd-journal-sdk`,
`macos-unifiedlogs`, `plist` (фаза 3), `wasmtime` (фаза 5).

**Правило адаптера:** каждый внешний крейт заперт за своим `trait`-ом в `forse-*`
(например `trait VolumeReader`, `trait LogParser`). Замена/форк крейта не трогает модель и UI.
Причина: большинство крейтов — 2026 года, 0–20★; доверяем, но проверяем на реальных образах.

### 5.2. Модель данных (именуется `forse-core::model`)

**EvidenceRef** (указатель на байты):
```
uri: "ev:sha256:<hex>/off=<hex>[:len=<n>][#<decoder>@<locator>]"
     примеры:
     "ev:sha256:ab12…/off=0x8fc0#evtx.record@118"
     "ev:sha256:ab12…/off=0x1a2c4:len=0x100#pe.header@0"
     "ev:sha256:cd34…/off=0x1c7e2#pcap.tls.client_hello@flow=C7f1"
     "ev:sha256:ef56…/off=0x1000000:len=0x1000#mem.page@pfn=4096"
```
`ev:<sha256>` — всегда исходный файл, попавший в кейс. Всё остальное (структурные
декодеры) детерминированно воспроизводимо из байт.

**Fact** — атомарное наблюдение из одного источника:
```rust
struct Fact {
  id: u64,                 // внутренний, из sequence; ключ стабильности — key
  key: String,             // sha256(evidence_sha || locator || kind || plugin@ver) — идемпотентность/резюм
  kind: Kind,              // dotted: "win.evtx.4688", "win.mft.entry", "net.flow", ...
  evidence: EvidenceRef,   // где это лежит
  time: Option<i64>,       // UTC ns
  time_basis: TimeBasis,   // Source | FileMftSi | FileMftFn | Derived | Untrusted | Unknown
  plugin: String,          // "win.evtx@0.1.0"
  actor: Option<EntityId>, // субъект (если есть)
  target: Option<EntityId>,// объект (если есть)
  attrs: serde_json::Value,// типизированные поля kind-а (схема в forse-core::kinds)
  confidence: f32,         // 1.0 для точных фактов
}
```
**Kind** — открытый реестр: каждый парсер объявляет схемы своих kind-ов (struct + serde).
Обязательные общие поля в `attrs`: `host` (если известен), `account` (имя учётки), `sid`, `logon_id`,
`process` (`pid`, `ppid`, `guid`, `image`, `cmdline`), `hash`, `path`, `ip`, `port`.

**Entity** — сущности, к которым факты привязываются (`forse-core::entities`):
| kind | канонический ключ `key` |
|---|---|
| Host | `host:<lower name>` (плюс machine GUID, если есть) |
| User | `sid:<S-1-5-…>` (Win) / `uid:<host>:<uid>` / `acct:<host>:<lower name>` |
| LogonSession | `logon:<host>:<logon_id>:<type>` |
| Process | `procguid:<guid>` (предпочтительно) / `proc:<host>:<pid>:<start_ns>` |
| File | `file:<sha256>` (если хеш есть) / `file:<host>:<vol>:<record>` / `path:<host>:<lower path>` |
| Endpoint | `ip:<ip>` / `ip:<ip>:<port>` |
| Domain | `domain:<lower>` |
| Flow | `flow:<evidence_sha>:<uid>` |
| RegistryKey | `reg:<host>:<hive>:<key>` |
| Service | `svc:<host>:<name>` |
| Task | `task:<host>:<name-or-path>` |
| Cert / Device / Email / Script / Artifact | аналогично (`cert:<sha1>`, `usb:<serial>`, `email:<message-id>`, …) |

**Edge** — типизированная связь между сущностями, каждая поддержана ≥1 фактом:
```rust
struct Edge {
  id: u64,
  src: EntityId, dst: EntityId,
  relation: Relation,      // spawned, connected, logon, wrote, ran_service, scheduled, read_key, set_value, resolved, injected_into, …
  support: Vec<FactId>,    // факты-доказательства
  rule: String,            // id правила/эвристики, породившей ребро
  confidence: Confidence,  // Hard (1.0) | Soft(score)
  t_ns: Option<i64>,       // время события (для порядка)
}
```
**Confidence**: `Hard` — связь по точному идентификатору (logon_id+host, process guid/pid+start,
hash, ip:port+время, MAC); `Soft(0..1)` — эвристика (имя+время, «родитель был жив»).

**IDs**: внутренние `u64` из DuckDB sequence; внешняя стабильность — через `key` фактов и
канонические `key` сущностей. Повторный инжест того же источника — идемпотентен.

**Время**: `i64` нс UTC; `time_basis` обязателен (мы показываем, откуда время взято:
лог, SI/FN NTFS, «выведено», «не доверяем»). `Untrusted` — время не входит в таймлайн по
умолчанию (показывается серым/с пометкой).

### 5.3. Хранилище кейса

Кейс — папка: `case.forse/` → `case.duckdb`, `manifest.json`, `blobs/` (карва/выгрузки).
Доказательства не копируются по умолчанию; в манифесте — пути + sha256 (опция «включить в кейс»).

Схема DuckDB (v0, версионируется полем `schema_version` в manifest):
```sql
CREATE TABLE evidence(id UBIGINT, sha256 TEXT UNIQUE, size UBIGINT, path TEXT, format TEXT,
                      host_hint TEXT, added_at TIMESTAMP, status TEXT);
CREATE TABLE facts(key TEXT UNIQUE, id UBIGINT, kind TEXT, evidence_id UBIGINT, locator TEXT,
                   time_ns BIGINT, time_basis TEXT, plugin TEXT, actor UBIGINT, target UBIGINT,
                   attrs JSON, confidence FLOAT);
CREATE TABLE entities(id UBIGINT, kind TEXT, key TEXT, host UBIGINT, label TEXT, attrs JSON, UNIQUE(kind,key));
CREATE TABLE edges(id UBIGINT, src UBIGINT, dst UBIGINT, relation TEXT, support UBIGINT[],
                   rule TEXT, confidence FLOAT, hard BOOLEAN, t_ns BIGINT);
CREATE TABLE findings(id UBIGINT, severity TEXT, title TEXT, attack TEXT[], rule TEXT,
                      facts UBIGINT[], edges UBIGINT[], t_ns BIGINT, status TEXT DEFAULT 'new');
CREATE TABLE coverage(evidence_id UBIGINT, plugin TEXT, status TEXT, detail TEXT);
CREATE TABLE marks(id UBIGINT, kind TEXT, target TEXT, note TEXT, created_at TIMESTAMP);
CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT);   -- schema_version, настройки кейса
```
Индексы DuckDB — на `facts(kind)`, `facts(evidence_id)`, `entities(key)`, `edges(src)`, `edges(dst)`.
Граф в памяти (petgraph) строится **только под запрос** (временное окно / вектор / тип), не целиком.

**Один писатель на кейс.** Кейс открывается на запись одним процессом (advisory-lock
`case.forse/lock`): GUI — писатель и запускает инжест/анализ внутри себя; CLI-команды,
меняющие кейс (`add`, `analyze`), берут тот же лок и отказываются, если кейс уже открыт.
Читающие команды (`facts`, `graph`, `report`) и вьюеры открывают БД read-only и могут
работать параллельно. Сценарий «GUI открыт + `forse add` снаружи» в MVP не поддерживается.

### 5.4. Конвейер приёма и анализа

```
inject(paths)
  └─ detect: infer → magika → extension → entropy → yara   (каскад, первый уверенный ответ)
  └─ admit: sha256, size, format; container читается на месте (без распаковки на диск)
       └─ resumable: если sha уже в кейсе — пропустить (кроме --reparse)
  └─ route → adapter (evidence/container/volume/fs → parser-плагин)
       └─ parse (стрим фактов; параллельно по записям; ошибки записи не валят файл)
  └─ normalize: entity resolution (жёсткие ключи → merge) → типизированные рёбра
  └─ correlate: YAML-правила + эвристики (soft) → новые рёбра и findings
  └─ project: индексы для UI (карта/таймлайн/таблица) — ленивые
```

- **Параллелизм:** единица работы верхнего уровня — доказательство (rayon); внутри —
  запись/чанк (MFT-записи, EVTX-chunk, батчи пакетов pcap, страницы памяти). Диспетчер
  pcap: 5-tuple → hash → воркер (все пакеты потока в одном воркере).
- **Память:** mmap для raw-образов; для контейнеров (E01/VMDK/QCOW2) — свой `Read+Seek`
  адаптер; накладные расходы памяти не зависят от размера образа.
- **Детерминизм:** результаты не зависят от порядка завершения потоков (ключи, сортировка
  при проекции); тест: два прогона — побайтово равные выгрузки фактов/рёбер.
- **Прогресс и UX:** события прогресса (этап, %, ETA, счётчики) через канал в UI; CLI — полоса.

### 5.5. Плагины

Три вида, все пишут **только факты/сущности/рёбра** (никакого UI):

1. **Парсеры (native Rust).** `forse-plugin-api::Parser`:
   ```rust
   fn id(&self) -> PluginId;                        // имя@версия
   fn probe(&self, head: &[u8], meta: &EvidenceMeta) -> f32;  // уверенность 0..1
   fn parse(&self, ev: &dyn EvidenceReader, out: &dyn FactSink) -> Result<()>;
   ```
   `EvidenceReader` — только чтение (байты/READ+SEEK/структурные под-вью). `FactSink` —
   поток emits. Контракт: детерминированно, никогда не падать на битых данных, никогда
   не «молчать» об ошибках (→ `coverage`), каждая запись несёт locator.
2. **Детекторы-данные** (не код): YAML-корреляции поверх фактов/рёбер (правила-паттерны и
   временные последовательности); Sigma-правила поверх нормализованных лог-событий
   (`sigma-rust`/`tau-engine`-подобный матчинг); YARA-X по файлам и памяти; сетевые
   детекты поверх Zeek-подобных flow-фактов (Sigma network logsources + beacon-score).
3. **WASM-плагины** (фаза 5, `wasmtime`): тот же контракт, read-only API
   (`read(evidence, off, len)`, `query(facts/entities/edges)`, `emit(fact/edge/finding)`),
   лимиты CPU/RAM; для сторонних/шарящихся плагинов.

**Манифест плагина** (`plugin.toml`): id, version, kind (`parser|detector|wasm`), capabilities
(какие evidence kinds читает), emits (kind-и), лицензия, apache-совместимость.

**Провенанс:** каждый факт/ребро/находка несут `plugin@version` и `rule_id`; в кейсе
хранится список плагинов с версиями (воспроизводимость).

### 5.6. Корреляция, связи, векторы, находки

- **Жёсткие связи (Hard):** SID; `logon_id` (+host, время); process GUID / pid+start-time;
  хеш файла; ip:port+время; MAC; hostname/serial.
- **Мягкие (Soft):** «родитель жив, когда рождён ребёнок»; «процесс писал файл → файл
  исполнен»; «SID залогинился → процессы той же сессии»; «IP из netscan памяти = IP из
  pcap-флоу»; совпадение имени/пути в окне времени; SNI/JA4.
- **Вектор** = связная компонента по `(principal, logon_session)`: консоль пользователя и
  RDP-сессия злоумышленника — разные дорожки. Демюкс: 4624 type/LogonId, TS 1149, 4647,
  Sysmon 3 (who made the connection), type 3/5/10, SID-контекст процессов.
- **Сжатие графа для карты:** каждому узлу/ребру — «интересность» (severity находки,
  редкость события в кейсе, пересечение источников, число жёстких связей). В карту по
  умолчанию попадает сжатая цепочка (сотни узлов), полный граф — раскрытием/фильтром.
- **Finding**: `{severity, title, attack: [Txxxx], rule, facts[], edges[]}`. Правила:
  ```yaml
  id: correlation.lolrmm.c2
  title: "LOLRMM: RMM-бинарник вне Program Files + не-вендорный C2"
  severity: critical
  attack: [T1219, T1543.003]
  match:
    - { var: p, entity: Process, filter: { image.under: 'C:\\ProgramData', image.under_not: 'C:\\Program Files' } }
    - { var: c, edge: connected, from: p, filter: { port: 7070 } }
  within: 15m
  ```
  Движок: связывание переменных по сущностям/рёбрам, временное окно, выдача finding с
  указателями на факты/рёбра и «объяснением» (какое условие выполнено).
- **Готовый набор правил (MVP):** ≥10 корреляций: 4624→4688/4688-Sysmon→5156; 7045 после
  доставки файла; Run-ключ после новых бинарей; LSASS access; очистка журнала 1102;
  Kerberos/брутфорс (4625×N); persistence-стек; RDP-сессия из внешнего IP с последующей
  сетевой активностью; LOLRMM; «файл создан до установки ОС» (born-before-install).

### 5.7. Привязка доказательств к хосту (авто)

Кандидаты имени хоста: поле `Computer` в EVTX/Sysmon, реестр `ComputerName`, DHCP/NBNS в
pcap, имя из профиля памяти, манифест коллекции, имя файла/папки. Дополнительные ключи:
наборы SID, MAC, IP, временные диапазоны. Итог: предложение «этот трафик — с этого хоста»
со списком совпадений и уверенностью; пользователь может пришпилить/отвязать.

### 5.8. UI (egui 0.38 + eframe/wgpu)

**Экраны**

1. **Кейсы** (старт): список, «Новый кейс», «Открыть», импорт `.forse`.
2. **Обзор кейса — ГЛАВНЫЙ ЭКРАН** («Обозреватель артефактов»):
   - шапка: имя кейса, чипы хостов, счётчик находок, **большая кнопка «Открыть граф»**;
   - левая колонка: «Источники» (карточки: формат, размер, хост, статус, время разбора,
     покрытие), зона drag&drop «добавить доказательства»;
   - центр: «Артефакты» — дерево категорий (Пользователи, Сессии, Процессы, Сеть, Файлы,
     Реестр, Службы, Задачи, Почта, …) → виртуализированный список (egui_table) с
     поиском и фасетами; клик по артефакту → инспектор справа;
   - правая колонка: инспектор (выделенный артефакт → факты → evidence → hex) и лента находок;
   - низ: «Покрытие» — что не прочитано/нет парсера/ошибки.
3. **Карта** (timeline-граф; открывается кнопкой): X = время, дорожки = векторы; узлы —
   значимые сущности; рёбра сплошные (Hard) / пунктир (Soft); панель слева — векторы и
   находки; справа — инспектор; фильтры: окно времени, вектор, тип, поиск; LOD (свёртка
   в «счётчик фактов»); «свернуть в цепочку» (линейный kill-chain для отчёта).
4. **Таймлайн**: плоский список событий с фасетами; выделение диапазона фильтрует карту/таблицу.
5. **Факты**: таблица + SQL/фильтр-строка поверх DuckDB; виртуализация.
6. **Память** (фаза 4): VAD-treemap адресного пространства процесса, PFN-heatmap,
   список аномалий (RWX, private-exec, скрытые модули, инъекции).
7. **Правила/плагины**: список правил, покрытие, версии.

**Общие компоненты:** инспектор + вьюеры: hex (hxy-view) со структурными декодерами для
kind-ов (EVTX BinXML, MFT record, registry value, PE header, TLS ClientHello/поток, запись
журналов, структура памяти по офсету); командная палитра (Ctrl+K); тёмная тема.

**Язык.** Идентификаторы модели (kind, relation, entity key, id правил) — всегда English.
Строки UI и отчётов — через каталог i18n (`ru`, `en`), по умолчанию язык ОС (fallback en),
переключатель в настройках; `title` правил — как в правиле (обычно en, ru-перевод опционален).

**Граф-рендер:** собственный `egui::Painter` с viewport-culling и lanes-layout (X по
времени, дорожки по векторам). Свой force-directed не используем. При >10⁴ видимых
элементов — заготовленная точка расширения через `egui_wgpu::CallbackTrait` (instanced quads).

**Память:** визуализация — не «файлики»: VAD-treemap (прямоугольник = регион, площадь =
размер, цвет = тип/protection) + карта физических страниц (PFN → владелец/тип) + лента
найденного структурным сканом; клик по региону/странице → hex.

### 5.9. CLI (`forse`)

```
forse new <case.forse>
forse add <case.forse> <path>... [--host <name>] [--as <format>] [--reparse]
forse analyze <case.forse> [--rules dir]          # correlation + findings (add тоже запускает инкрементально)
forse status <case.forse>
forse facts <case.forse> [--kind ...] [--host ...] [--since ...] [--json]
forse graph <case.forse> [--format dot|json|mermaid]
forse report <case.forse> -o report.html
forse rules list|validate <file>
forse open <case.forse>                            # GUI
forse serve <case.forse>                           # фаза 5: read-only раздача
```
CLI и GUI — об одном `forse-core`; CLI обязателен для тестов/автоматизации.

### 5.10. Экспорт и обмен

- `.forse` бандл: `case.duckdb` + `manifest.json` + опц. доказательства/блобы (zip).
- Отчёт `report.html`: находки, цепочки, evidence-ссылки (самодостаточный HTML).
- Позже: CASE/UCO, STIX 2.1 (находки/обсерваблы).

## 6. Объём парсинга по фазам

**Ф0–Ф2 (Windows-ядро, MVP)**
- Образы: raw/dd (split), E01, VHDX; таблицы GPT/MBR; NTFS (MFT, USN `$J`, `$LogFile` — опц.).
- Логи: EVTX (Security, System, Sysmon, PowerShell 4104, TerminalServices, TaskScheduler, WMI,
  Defender); реестр: Run/RunOnce, Services, Amcache, ShimCache, UserAssist, USBSTOR, RDP-история,
  BAM, SAM-список пользователей; Prefetch; LNK/jumplists (базово).
- Сеть: pcap/pcapng → flow-билдер (conn, dns, http, tls ClientHello+JA4, файлы-карвинг минимальный).
- Память: форматы (raw/LiME/AVML/crash dump/hiberfil/vmem), pslist (дерево), cmdline, netscan.
- Детекты: Sigma (базово, через sigma-rust), YARA-X, 10+ YAML-корреляций, ATT&CK-маппинг.

**Ф3 (Linux + расширение)**
- Linux: journald, auditd, auth.log, wtmp/utmp/btmp, bash/fish history, cron/at, systemd units,
  ssh authorized_keys/known_hosts, dpkg/apt; ext4 (inode, journal), ФС образа.
- Коллекции: KAPE, Velociraptor, CyLR, UAC (zip/tar + манифест); VSS.
- Браузеры (Chromium/Firefox), почта (EML/MBOX/MSG), прошивки (binwalk → SquashFS/UBIFS/JFFS2;
  UEFI FFS-модули/NVRAM).
- macOS-парсеры: unified logs, plist/launchd, FSEvents (библиотеки есть).

**Ф4 (глубина)**
- Память: handles, реестр из памяти, модули/DLL, инъекции, YARA-скан, strings, VAD/PFN-визуализация.
- ФС: APFS, HFS+, XFS, Btrfs, UFS; BitLocker/LUKS unlock (ключи из памяти/пароль); FileVault — позже.
- Windows: WMI repository, SRUM, Windows Search, $I30, Amcache deep.

**Ф5 (платформа)**
- WASM-плагины, `forse serve` (read-only веб/API для команды), CASE/STIX, PDF-отчёт,
  сохранённые представления, заметки (marks), экспорт цепочек.

## 7. Ожидания по производительности и ресурсам

| Операция | Цель (проверяется бенчмарком в repo) |
|---|---|
| Хеш доказательства | 1–2 ГБ/с (BLAKE3/SHA-256 hw) |
| EVTX | 50–150 МБ/с на файл (крейт: 30 МБ ≈ 20 мс на 8 потоках) |
| MFT | 1M записей — секунды (ориентир Issen: 1.25M MFT + 312k EVTX = 5.4 с) |
| pcap | 100–300 МБ/с на ядро; 10 ГБ ≈ 1–2 мин на 8 ядрах |
| Память 16 ГБ | чтение mmap ~10 с; pslist+cmdline+netscan+YARA 30–120 с; всё ≤ 3–5 мин |
| Граф | 1M фактов → 200–400k узлов; корреляция 10–30 с; фильтр-подграф < 200 мс |
| Поиск | по 10M фактов < 1 с (DuckDB) |
| Кейс-БД | 10M фактов ≈ 1–3 ГБ; RAM разбора ≤ 4–8 ГБ **независимо от размера образа** |
| UI | 60 fps до ~50–100k видимых элементов (culling); выше — wgpu-проход |
| Железо | 16 ГБ RAM достаточно для 64–128 ГБ образов и 16–32 ГБ дампов; 8+ ядер — линейно |

**Эталон для бенчмарков** фиксируется в `benches/README.md`: сейчас это машина разработки
(archer: 16 потоков, 30 ГБ RAM, NVMe). Числа §7 — цели-ориентиры; фактические результаты
каждого прогона пишутся в `benches/results/<дата>.md` (CPU/RAM/диск, коммит). Корпус для
больших бенчмарков (≥10 ГБ) хранится вне `~/Projects` (свободно ~130 ГБ на `/srv`).

## 8. Порядок разработки и приёмка

План детализируется на Ф0–Ф2 (MVP); Ф3–Ф5 — контуром, уточняются после Ф2.

**Ф0 — Каркас (2–4 дня).** Workspace, схема кейса (DuckDB) + manifest, `forse new/add/status`,
детект формата, хеширование, журнал покрытия; синтетические фикстуры.
*Приёмка:* `forse add` на папке с evtx/реестром/pcap/zip → evidence со статусами и
форматами; повторный `add` — no-op (резюмируемость); тесты зелёные.

**Ф1 — MVP-ядро (Windows) (1.5–3 недели).** NTFS+MFT+USN, EVTX-нормализация, реестр-артефакты,
Prefetch, pcap→flows, память pslist/cmdline/netscan; entity resolution; 10+ корреляций;
находки; `forse facts`/`graph --format json`; тесты детерминизма; бенчмарки.
*Приёмка:* на реальном образце (лаба/публичный кейс) — факты из ≥5 источников, ≥10 находок,
жёсткие связи по logon_id/GUID/ip:port, кликабельные evidence-ссылки (JSON), время прогона
в пределах таблицы §7.

**Ф2 — GUI-альфа (2–3 недели).** egui: кейсы, главный экран-обозреватель, «Открыть граф» →
карта (timeline-граф), таймлайн, таблица фактов, инспектор, hex/структурные вьюеры.
*Приёмка:* скриншоты живого стенда; клик по ребру → hex с правильным офсетом; карта
фильтруется по вектору/времени; главный экран показывает все источники и артефакты.

**Ф3 — Linux + расширение (3–4 недели).** Linux-артефакты + ext4; коллекции; браузеры; почта;
прошивки; Sigma-движок; YARA-X; macOS-парсеры; правила шаринга.
*Приёмка:* Linux-лаб (auditd/journald/ssh/cron) + Windows-лаб; ≥2 новых источника в
графе; firmware-образ разобран до файловой системы и артефактов.

**Ф4 — Глубина памяти (2–3 недели).** VAD-treemap/PFN-карта, инъекции, handles, реестр в
памяти; APFS/XFS/Btrfs; BitLocker/LUKS unlock.
*Приёмка:* на дампе виден процесс с инъекцией (подсвечен), VAD кликается в байты.

**Ф5 — Платформа (2–4 недели).** WASM-плагины, serve, CASE/STIX, PDF-отчёт, marks/views.
*Приёмка:* внешний плагин (wasm) добавляет свой kind и правило; кейс открывается «гостем» через serve.

**Оценка объёма:** MVP (Ф0–Ф2) ≈ 15–25k строк своего Rust + ~20 крейтов ≈ 1–1.5 мес при
работе с агентами. Полный продукт ≈ 50–70k LOC, 4–6 мес. Один человек с агентами.
После Ф1 — рабочий CLI; после Ф2 — «показывай картинки».

## 9. Тестовый корпус и проверка

1. **Синтетика в repo** (`tests/fixtures/`): маленькие образцы каждого формата; юнит-тесты
   парсеров; fuzz-цели (`cargo-fuzz`) для критичных парсеров.
2. **Открытые датасеты** (`corpus/` — скрипт скачивания): Digital Corpora (M57, govdocs),
   DFIRMadness Szechuan Sauce, MemLabs, образцы Volatility (Cridex, Win7SP1x64), тестовые
   образы libyal (EVTX/hive/ewf), pcap-примеры (Wireshark sample captures), OpenWrt-прошивки
   (OpenWrt/DD-WRT), Linux-образы (Ubuntu cloud image). Интернет нужен только для
   разработки/скачивания корпуса — рантайм офлайн. Диск: ~130 ГБ свободно на `/srv`,
   корпус качаем выборочно с лимитом размера; аккаунты не требуются (если датасет
   потребует — спросим владельца).
3. **Лабы:** приоритетно — готовая лаба владельца (приёмочный тест Ф1–Ф3). Если её нет —
   строим сами на PVE-стенде: Windows 10 22H2 x64 + Windows 11 x64 (по ресурсам) +
   Ubuntu 22.04/24.04. Сценарий: RDP-сессия «злоумышленника», Mimikatz-подобная активность,
   служба/AnyDesk-подобный бинарь, Run-ключ, очистка журнала; Linux: ssh-брутфорс, cron,
   auditd. Сбор: диск (raw; qcow2→raw), дамп памяти (WinPmem/AVML), pcap на бридже, EVTX и
   логи; эталон = сценарий лабы.
4. **CI и Windows-проверка:** GitHub Actions `ubuntu-latest` + `windows-latest` (build + tests);
   GUI на Windows проверяется в Windows-VM на PVE (Linux — основная машина разработки).
5. **Дифференциальные оракулы:** процессы памяти — против Volatility 3; EVTX — против
   python-evtx/Hayabusa-выгрузок; MFT — против MFTECmd/`mft`-крейта; SRUM — против Yamato-бенчмарка.

## 10. Риски

| Риск | Мера |
|---|---|
| Крейты 2026 года, 0–20★, один вендор | trait-обёртки; тест-корпус на реальных образах; план форка; фиксировать версии в Cargo.lock |
| Сложность памяти (символы, KASLR, версии Windows) | не переизобретать: `mem4n6` + ISF; свой слой только для склейки/визуализации |
| Ложные связи корреляции | Hard/Soft, объяснение каждого ребра, «не уверен» ≠ связь; finding только по правилу |
| Падение/зависание на битом файле | парсеры panic-free + fuzz; запись в кейс транзакционно; ошибка записи → coverage |
| Лицензии | только Apache/MIT/BSD; AGPL/GPL не линкуем |
| Расползание объёма | firmware/мобилки/облако/APFS — не раньше Ф3/Ф4; MVP строго Windows-ядро |
| Производительность UI на больших графах | culling + LOD с самого начала; wgpu-точка расширения |
| Потеря доверия к результату (целостность) | evidence read-only, sha256, журнал, coverage, детерминизм |

## 11. Что решено мной (проверить при чтении)

- Лицензия: `MIT OR Apache-2.0` (двойная, стандарт Rust).
- Репозиторий: `~/Projects/FORSe` (существующая git-заглушка), remote `github.com/ilyastar9999/FORSe`
  (публичный, open source), имя пакета `forse`.
- Один писатель на кейс (advisory-lock); GUI — писатель; read-only команды параллельны.
- Язык: идентификаторы — English; UI/отчёты — i18n ru/en (по умолчанию язык ОС).
- План: детально Ф0–Ф2, Ф3–Ф5 контуром. CI: GitHub Actions (linux + windows).
- Бенчмарки: эталон — archer (16 потоков, 30 ГБ RAM, NVMe); результаты в `benches/results/`.
- Хранилище кейса: **DuckDB** (факты/сущности/рёбра) + `manifest.json` + `blobs/`.
- UI: **egui 0.38 / eframe + wgpu**; граф — свой painter с lanes-layout (не `egui_graphs`).
- «Вектор» = компонента по (principal, logon_session).
- Названия экранов: «Обзор кейса» (главный), «Карта» (timeline-граф), «Таймлайн», «Факты», «Память».
- Плагин-система: native trait + YAML/Sigma/YARA as data; WASM — фаза 5.
- Формат времени: UTC ns + `time_basis`; `Untrusted` не в таймлайне по умолчанию.

## 12. Что остаётся строителю

- Точные грамматики YAML-правил (v0) и Sigma-маппинга полей под наши kinds — отдельный `docs/rules.md`.
- Какие именно крейты за какими trait-ами и порядок их интеграции.
- Детали вьюеров по kind-ам (какие колонки/декодеры).
- Дизайн-токены/тема UI, раскладка панелей по умолчанию.
- Стратегия кеширования промежуточных результатов парсинга (если понадобится).
