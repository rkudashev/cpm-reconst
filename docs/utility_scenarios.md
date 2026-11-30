# Сценарии использования I7565CPM.dll: разбор фирменной утилиты CPMUtility.exe

Источник сценариев — `CPMUtility.exe` («CANopen Master Utility» V2.63, ICP DAS):
GUI, которым поставщик пользуется с той же `I7565CPM.dll`, что мы
реконструируем. Здесь собрано, **какие вызовы DLL и в каком порядке** делает
утилита, с какими аргументами и как реагирует на коды возврата — и какие из
этого получились тесты (`../test/`, сценарии `u_*`, матрица 27/27).

## 1. Что представляет собой утилита

- **.NET-сборка** (WinForms, C#), 32-битный PE с единственным импортом
  `mscoree.dll!_CorExeMain` — декомпилируется ILSpy, а не Ghidra.
- Вся работа с `I7565CPM.dll` — через один класс-обёртку `APIClass`
  (`[DllImport]`-декларации + методы-диспетчеры по полю `DriverName`:
  `"CPM100"` → `CPM100U.dll`, `"I-7565-CPM"` → `I7565CPM.dll`,
  `"PISO-CAN"` → `PISOCANCPM.dll`). Ниже — только ветка `"I-7565-CPM"`.
- Формы (обработчики → вызовы DLL):

| Форма / класс | Заголовок | Что делает |
|---|---|---|
| `CPMUtility` | CANopen Master Utility | дерево мастеров/узлов, вкладки NMT, SYNC, EMCY, SDO, RxPDO, TxPDO, страница устройства; таймер событий 100 мс |
| `MasterInitial` | Initial Master | подключение мастера («>»), отключение («<») |
| `NodeScan` | Add Node / Load EDS File | скан узлов, добавление, загрузка EDS (один класс, два заголовка) |
| `TestForm` | Test Slave Object | встроенный 12-шаговый тест объекта узла |
| `CAN_2015C…CAN_2088C` | страница устройства | DEMO конкретных модулей: DI/DO/AI/AO/RTD/PWM/счётчики |
| `PM_Utility`, `PM_4324A` | PM-3112/3114/3133/3033/4324A-CPS | страницы счётчиков электроэнергии |

Исходники декомпиляции лежат в `../re_work_utility/out/src/` (как получены —
приложение A). Ссылки вида `CPMUtility.cs:1250` — на эти файлы.

## 2. Какие функции DLL используются и как они объявлены

Утилита объявляет **70 из 76** экспортов `I7565CPM.dll`. Не используются
(деклараций нет вовсе): `DelayAndResponseTimeout`, `MasterSendBootupMsg`,
`PDOInhibitTime`, `PDORemote_Fast`, `PDOWrite_Fast`, `RemoveAndResetNode`.

Все 70 P/Invoke-сигнатур сверены скриптом с нашим `I7565CPM.h` и с typedef'ами
каркаса (`harness.h`): **расхождений 0** (70/70 и 76/76). Хедер подтверждён
независимым «живым» потребителем — включая мелочи: `SetFunctionTimeout`
возвращает `void`, `SDOWriteData` принимает `TDLen` как `DWORD`, а `RDLen`
как `WORD *`; ISR — делегаты **без аргументов**; `EDS_Load` получает путь как
ANSI-строку (`char *`), не wide.

## 3. Конвенции обёртки (действуют во всех сценариях)

| Что | Значение | Откуда |
|---|---|---|
| `ComPort` | номер COM-порта из строки вида `COM3: I-7565-CPM` (`Substring(3, IndexOf(':') - 3)`) | `APIClass.GetBoard` |
| node-id мастера | `0` | `MasterInitial.Btn_Add_Click` |
| `BlockMode` | `1` (блокирующие) — всё, кроме трёх неблокирующих вызовов из §4 | `APIClass.BlockMode` |
| `DelayTime[BoardNo]` | по индексу скорости 0..7 (10k…1000k): `15, 7, 3, 1, 1, 0, 0, 0` мс | `APIClass.InitMaster` |
| `ResTimeout` | `200` | `APIClass.ResTimeout` |
| `Fun_Timeout` | `(7 - индекс скорости) * 500 + 1000` мс: 4500 (10k) … 1000 (1000k) | `MasterInitial.Btn_Add_Click` |
| буферы | SDO: `byte[100]` (главная форма и страницы устройств) / `byte[50]` (имя узла) / `byte[256]` (TestForm); PDO: `byte[8]`; `TData`: `byte[4]`; списки PDO-ID: `ushort[50]`; маппинг: `uint[8]`; SYNC: `ushort[5]`/`uint[5]` | обработчики |
| коды | 40 (Wait) и 41 (Processing) → «повторить по таймеру»; 25 (Abort) на вкладке SDO и в тесте — не ошибка, а «Abort:» + данные; 10 (NodeExist) в тесте — узел не удалять; прочие ≠ 0 → сообщение «… Error = N» | формы |
| таймеры | `Timer_Scan`, `Timer_Test`, `Timer_CheckEvent` — `Interval` не задан, т.е. 100 мс по умолчанию | `InitializeComponent` |

## 4. Сценарии

Запись `f(a, b)` — вызов экспорта `I7565CPM_f`; `port` — `ComPort` из §3.
В квадратных скобках — коды возврата, которые утилита обрабатывает особо.

### U01. «Initial Master»: подключение мастера (`MasterInitial.cs`)

Открытие диалога (`MasterInitial_Load`):

1. `GetVersion()`; если `< 200` — «The driver of I-7565-CPM is old version»,
   иначе список COM-портов из WMI как «COMn: I-7565-CPM».
   (`GetVersion()` нашей DLL = 204 = 0xCC — проходит.)

Кнопка «>» (`Btn_Add_Click`) при выбранном порте и скорости:

2. `SetFunctionTimeout(port, Fun_Timeout)` — **до** `InitMaster`;
3. `InitMaster(port, 0, baudIdx, 1)`; `≠ 0` → «Initialize Master Error = N»;
4. при успехе обёртка ставит оба ISR: `InstallNMTErrISR(port, cb)`,
   `InstallEMCYISR(port, cb)` (внутри колбэка — `GetNMTError` /
   `GetEMCYData`, см. U10);
5. включаются пункты меню AddNode / Load EDS / Test и таймер событий.

Выделение мастера в дереве (`AllTree_AfterSelect`, `NodeNo == 0`):
`GetFirmwareVersion(port, &ver, 1)` → `ver` десятично, при ошибке
«Unknow Version»; `GetVersion()` → «Dll Version».

Кнопка «<» (`Btn_Del_Click`): `ShutdownMaster(port)`.

### U02. «Add Node»: скан узлов (`NodeScan.cs`, заголовок «Add Node»)

`NodeScan_Load` включает `Timer_Scan`; `NodeScan_Scan` на первом тике:

1. `SetFunctionTimeout(port, Fun_Timeout + 3000)` — на время скана таймаут
   увеличен;
2. `ScanNode(port, 0, 0, byte[16], 0)` — неблокирующий, границы диапазона 0 и 0:
   `[40]/[41]` → выйти до следующего тика (так и работает опрос); другое `≠ 0` →
   «Node Scan Error = N»; `0` → шаг 3;
3. `SetFunctionTimeout(port, Fun_Timeout)`; `GetNodeList(port, byte[16], 1)`;
4. разбор обеих карт: бит `j` байта `i` = узел `8*i + j`. Узел, которого нет в
   карте `GetNodeList`, — кандидат (список «Total Node», «Node: 004»);
   есть — уже добавлен (список «Add Node», суффикс « (EDS)» если узел
   настраивался по EDS).

### U03. «Add Node»: добавление узла

Кнопка «>» (`Btn_Add_Click`) для узла из списка кандидатов:

1. сразу `AddNode(port, node, 1 /*AddMode*/, DelayTime[BoardNo], 200, 0)` —
   неблокирующий;
2. `Timer_Scan_Tick`: первый тик — `SetFunctionTimeout(port, Fun_Timeout + 3000)`;
   каждый тик — снова `AddNode(...)` с теми же аргументами: `[40]/[41]` →
   следующий тик; другое `≠ 0` → `SetFunctionTimeout(port, Fun_Timeout)` +
   «Add Node Error = N»; `0` → шаг 3;
3. `SetFunctionTimeout(port, Fun_Timeout)`;
4. `NMTGetState(port, node, &state, 1)`; ошибка → `state = 0` («Unknow State»);
5. `SetNodeObjectTree` — чтение объекта узла:
   - `SDOReadData(port, node, 0x1008, 0, &len, byte[50], 1)` — имя устройства (строка);
   - `SDOReadData` карт маппинга: `0x6200:0`, `0x6411:0`, `0x6000:0`, `0x6401:0` —
     `data[0]` = число записей;
   - `GetSYNCID(port, node, &cob, 1)` (ошибка → «SYNC: Null»),
     `GetEMCYID(port, node, &cob, 1)` (→ «EMCY: Null»);
   - `GetRxPDOID(port, node, &cnt, ushort[50], 1)`, затем для каждого ID
     `GetPDOMapInfo(cob, &no, &rxtx, &txtype, &evt, &cnt, uint[8], 1)`;
     то же для `GetTxPDOID`.

Кнопка «<» (`Btn_Del_Click`): `RemoveNode(port, node, 1)`; `≠ 0` →
«Remove Node Error = N».

### U04. «Load EDS File» (тот же `NodeScan`, другой заголовок)

Список узлов не сканируется, а задаётся картой `FE FF FF … FF` (все узлы
1…127). Кнопка «>»: диалог `*.eds`, затем как в U03, только вместо `AddNode`:

1. сразу `EDS_Load(port, node, path, DelayTime[BoardNo], 200, 0)`;
2. опрос по таймеру: `[40]/[41]` → следующий тик; `≠ 0` →
   `SetFunctionTimeout(port, Fun)` + «EDS File Load Error = N»; `0` → дальше;
3. `SetFunctionTimeout(port, Fun_Timeout)`; флаг `IfEDS[board][node] = true`;
   `NMTGetState`; дерево узла — как U03, но имя и маппинг берутся из EDS-файла
   (`[1008] DefaultValue` или `[DeviceInfo] ProductName`; объекты с
   `PDOMapping=1`), по SDO читаются только SYNC/EMCY/PDO-списки.

Для утилиты `EDS_Load` неблокирующий — это «41 → опрос → 40 … → итог», см. §6.

### U05. «Test Slave Object» — встроенный тест (`TestForm.cs`)

1. «Start Test»: `AddNode(port, node, 2 /*AddMode*/, DelayTime[BoardNo], 200, 0)`
   в цикле `while(true) { …; Thread.Sleep(1); }`, пока код `[40]/[41]`;
   `[10]` = NodeExist → узел после теста не удалять; `0` → удалить; иное →
   «Err: Node Add Error = N»;
2. `Timer_Test_Tick` (100 мс), **одно чтение на тик**, буфер `byte[256]`:

   | шаг | Index:Sub | шаг | Index:Sub | шаг | Index:Sub |
   |---:|---|---:|---|---:|---|
   | 1 | `0x1000:0` | 5 | `0x1400:1` | 9 | `0x1800:1` |
   | 2 | `0x1005:0` | 6 | `0x1401:1` | 10 | `0x1801:1` |
   | 3 | `0x1008:0` | 7 | `0x1402:1` | 11 | `0x1802:1` |
   | 4 | `0x1014:0` | 8 | `0x1403:1` | 12 | `0x1803:1` |

   `SDOReadData(port, node, idx, sub, &len, byte[256], 1)`; `0` и `[25]`
   печатаются как hex-данные, иное → «Err: Test … Error = N»;
3. после 12 шагов: `RemoveNode(port, node, 1)` — только если узел был
   добавлен самим тестом (шаг 1 вернул `0`).

### U06. Вкладка NMT

Состояние узла показывается числом: `4` Stop, `5` Operational, `127`
Pre-operational, иначе «Unknow State».

- «Change State» (`Combo_State` 0…4): `NMTChangeState(port, node, state, 1)`,
  `state` = `128` (Pre-op), `1` (Operational), `2` (Node Stop), `129`
  (Reset Node), `130` (Reset Communication); `≠ 0` → «Change State Error = N».
  После Reset (`129`/`130`) узел в дереве пересоздаётся: `NMTGetState` +
  `SetNodeObjectTree` (U03, шаг 5);
- «Set Guarding Protect»: `NMTGuarding(port, node, guardTime, lifeFactor, 1)`;
  `0` в любом поле → «Stop Protect»;
- «Set Heartbeat Protect»: `NMTHeartbeat(port, node, produceTime, consumeTime, 1)`;
  `produceTime == 0` → «Stop Protect».

### U07. Вкладки SYNC и EMCY

- «Change New ID» (SYNC): `ChangeSYNCID(port, node, cobId, 1)`;
- «Send SYNC Message»: обёртка `APIClass.SendSYNCMsg` делает три вызова —
  `GetCyclicSYNCInfo(port, ushort[5], ushort[5], uint[5], 1)`, затем
  `SendSYNCMsg(port, cobId, timer, times, 1)`, затем снова `GetCyclicSYNCInfo`.
  Поля по умолчанию: Timer `1000`, Times `0` (в списке «Continuous»);
- «Change New ID» (EMCY): `ChangeEMCYID(port, node, cobId, 1)`.

### U08. Вкладка SDO

Поля по умолчанию: Index `1000`, Sub-index `00`, «Write data (Hex)» `00 00 00 00`.

- «Read Data»: `SDOReadData(port, node, idx, sub, &len, byte[100], 1)`;
  `≠ 0` и `≠ [25]` → «Error Code = N»; иначе `len` байт hex с пометкой
  «OK:» или «Abort:»;
- «Write Data»: байты из строки через пробел (у токена длиннее двух символов
  берутся последние два), `SDOWriteData(port, node, idx, sub, n, byte[4]→TData,
  &rlen, byte[100] RData, 1)`; те же правила для кодов, печатаются
  записанные байты и ответ.

### U09. Вкладки RxPDO / TxPDO

Одинаковый набор кнопок, различается только `RxTx` (RxPDO = 0, TxPDO = 1):

| Кнопка | Вызов |
|---|---|
| New PDO (Cob ID hex, PDO No) | `InstallPDO(port, node, cob, rxtx, pdoNo, 1)` → `GetPDOMapInfo(cob, …, uint[8], 1)` |
| Remove PDO | `RemovePDO(port, node, cob, 0, 1)` — `Entry = 0` удаляет весь PDO |
| Change ID | `ChangePDOID(port, oldCob, newCob, 1)` |
| Set (Transmission Type) | `PDOTxType(port, cob, txType, 1)` |
| Set (Event Timer, только TxPDO) | `PDOEventTimer(port, cob, timer, 1)` |
| Add / Insert / Modify | `DynamicPDO(port, node, cob, rxtx, entry, index<<16 \| sub<<8 \| len, 1)`, `entry` = 1…8 (Add: число записей + 1, максимум 8; Insert: выделенная + 1 со сдвигом остальных) |
| Del | `RemovePDO(port, node, cob, entry, 1)` — `Entry ≥ 1` удаляет запись маппинга |
| Send Data (RxPDO) | `PDOWrite(port, cob, 0, n, byte[100], 1)` |
| Remote Data (TxPDO) | `PDORemote(port, cob, &dLen, byte[8], 1)` |

### U10. События: ISR + таймер 100 мс

- Ставятся при подключении мастера (U01, шаг 4) и **не снимаются** — в том
  числе при закрытии программы (`CPMUtility_Closed` вызывает только
  `ShutdownMaster` для всех мастеров).
- `UserNMTErrISR` → `GetNMTError(&board, &node, &mode)`, `UserEMCYISR` →
  `GetEMCYData(&board, &node, byte[8])`: событие достаётся **внутри колбэка**
  и складывается в очередь самой утилиты (256 записей);
- `Timer_CheckEvent_Tick` (100 мс): `PollingNMTEvent` → `mode == 1`
  «Node Guarding Fail», иначе «Heartbeat Fail»; `PollingEMCYEvent` → 8 байт;
  затем **один TxPDO за тик** по кругу: `GetPDOLastData(cob, &isNew, &dLen, byte[8], 1)`,
  `isNew ≠ 0` → «Auto …» (значение `dLen` игнорируется).

### U11. Страницы устройств CAN-20xxC

Везде `Node = API.NodeNo`, `BlockMode = 1`, `TData = byte[4]`, `RData = byte[100]`,
данные PDO `byte[8]`; код возврата проверяется только на `== 0`
(`GetPDOLastData` — на `== 0 && IsNew != 0`, `DLen` не читается).

| Страница | Действие | Вызовы (Index:Sub / TDLen / данные) |
|---|---|---|
| CAN-2053C | «Get DI Status» | `SDOReadData(0x6000:1)`, `SDOReadData(0x6000:2)` |
| CAN-2057C | чтение при создании страницы; «on/off» DO0…DO15 | `SDOReadData(0x6200:1)`, `(0x6200:2)`; запись бита: `SDOWriteData(0x6200:1\|2, 1, {DO_data с битом})` |
| CAN-2054C/2055C/2060C | «Start DI» → `timer2` 100 мс → «Stop DI» | `SDOWriteData(0x1800:5, 2, {E8 03})` (event timer 1000 мс); `GetPDOLastData(0x180 + node)`; стоп `{00 00}` |
| CAN-2017C/2018C/2019C/2026C (AI) | «Start detect AI» → таймер → «Stop detect AI» | `SDOWriteData(0x2004:(ch+1), 1, {тип})`; `SDOWriteData(0x1801\|0x1802\|0x1803:5, 2, {E8 03})`; `GetPDOLastData(0x280 + node)` (каналы 0…3), `0x380 + node` (4…7), `0x480 + node` (8…9); стоп `{00 00}` |
| CAN-2015C (RTD) | запись при создании страницы; «RTD Input Interrupt» | `SDOWriteData(0x2004:0, 1, {20})`; `SDOWriteData(0x6423:0, 1, {01})`; `(0x6421:(ch+1), 1, {режим})`; `(0x6424\|0x6425\|0x6426:(ch+1), 4, предел LE16)`; опрос `GetPDOLastData(0x280\|0x380 + node)` каждые 155 мс |
| CAN-2024C / CAN-2026C (AO) | «Start AO» / «Stop AO» | `SDOWriteData(0x2004:(ch+1), 1, {тип 0x30…0x35})`; `SDOWriteData(0x6411:(ch+1), 2, RAW LE16)`; стоп `{00 00}` |
| CAN-2088C | «Output PWM» / «Stop PWM» | `SDOWriteData(0x3102:(ch+1), 4, частота 24 бита)`; `(0x3103:(ch+1), 2, {мл.байт частоты, duty})`; `(0x3100:(ch+1), 1, {01})`; стоп `(0x3100:(ch+1), 1, {00})` |
| CAN-2088C | «Start Counter» → `Timer1` 100 мс → «Stop» / «Clear» | `SDOWriteData(0x1A04:0, 1, {02})`; `(0x1804:1, 4, {70 05 00 00})`; `(0x1804:2, 1, {FF})`; `(0x1801…0x1804:5, 2, {F4 01})`; `GetPDOLastData(0x280 + node)`, `(0x380 + node)`, `(0x480 + node)`, `(0x570)` — константа; стоп `{00 00}`; сброс `(0x3002:1…7, 1, {01})` |

### U12. Страницы PM-3112/3114/3133/3033-CPS и PM-4324A-CPS

Тот же стиль (`byte[100]`/`byte[4]`/`byte[8]`, только `== 0`), но опрос идёт из
**`System.Threading.Timer`** — поток пула, период 2000 мс (`updateUI`), а
кнопки пишут из потока UI: два потока внутри DLL одновременно (U13).

При открытии страницы (3133/3033): `SDOReadData(0x3211:0)` ×2 (CheckMCU —
по коду включаются вкладки Harmonics / Dip-Swell), `0x320B:5`, `0x320D:1`,
`0x6200:1`, `0x2010:1`, `0x100A:0` (версия прошивки — строка), `0x320D:2`.
Один тик опроса: `0x3200…0x3209:1…4` (float32 LE), `0x6200:1`, `0x2010:1`,
`0x320E:1…3`, `0x320F:1…3`, `0x3210:1…3`, `0x320A:1`, `0x320A:2`, гармоники
`0x3211:1…30`, `0x3212:1…30`, провалы/выбросы `0x3213…0x3216:1…3`.
Записи: `0x320B:1`, `:2` (PT/CT, LE16), `0x320B:6`, `:3`, `:5` (1 байт),
`0x3217:1…3` (LE16), `0x3217:1…3` нули («Disable»), `0x3217:4`, `:5` (`55 00`),
`0x320C:1` (`55`, «Reset Energy»), `0x6200:1` и `0x2010:1` (биты DO),
`0x1010:1` (`"save"`, 4 байта).
PM-4324A: то же с `Sub_Meter` (0…7): `0x3200…0x3209:(Sub*4+i)`,
`0x320F/0x3210/0x3211:(Sub*3+i)`, `0x320A:(Sub*2+1|2)`; при открытии —
`0x320C:1`, `0x320E:1`, `0x320E:3`.

### U13. Закрытие программы

`CPMUtility_Closed`: `ShutdownMaster(port)` для каждого мастера в дереве
(для I-7565-CPM мастер = COM-порт). ISR не снимаются.

## 5. Покрытие тестами

Каждый сценарий утилиты повторён в `../test/scenarios.cpp` блоком S15–S27
(префикс `u_`), аргументы и размеры буферов — как в утилите. Матрица
`py -I run_all.py` — **27/27** (оригинал ↔ реконструкция: коды возврата,
буферы, кадры шины).

| Утилита | Сценарий матрицы | Что проверяется сверх существовавших 14 |
|---|---|---|
| U01 | `u_connect` | 8 скоростей подряд (init → shutdown), ISR после init, **таймаут по умолчанию 1000 мс при `SetFunctionTimeout` до `InitMaster`**, ошибка init (35) и повторный init |
| U02 | `u_scan` | `ScanNode(0,0,block=0)`: `41 → опрос → 0`; разбор карт; молчание устройства: `41 → 40 → 35` |
| U03 | `u_addnode` | `AddNode(block=0)` с опросом; чтение объекта узла (`byte[50]`, `ushort[50]`, `uint[8]`); `'('`-зависание: `41 → 40 → 35` |
| U04 | `u_eds` | `EDS_Load(block=0)`: `41 → опрос → 0`; отсутствующий файл → 50; дерево из EDS |
| U05 | `u_slave_test` | `AddNode(mode=2)` + 12 чтений в `byte[256]` |
| U06 | `u_nmt` | все 5 состояний (128/1/2/129/130), нулевые Guard/Life/Produce |
| U07 | `u_sync_emcy` | `GetCyclicSYNCInfo` до/после, Times = 0 |
| U08 | `u_sdo_tab` | чтение/запись «по умолчанию», abort как «Abort:», TDLen 1/4/8 |
| U09 | `u_pdo_edit` | 8 записей `DynamicPDO`, удаление записи (Entry ≥ 1), `PDOWrite` offset 0 в 8 байт, `PDORemote`/`GetPDOLastData` в `byte[8]` |
| U10 | `u_isr_queue` | `GetNMTError`/`GetEMCYData` **внутри ISR**, разбор очереди утилиты, закрытие без снятия ISR |
| U11 | `u_device_io` | 83 вызова страниц CAN-20xxC: TDLen 1/2/4, COB-ID `0x180/0x280/0x380/0x480 + node`, `0x570` |
| U12 | `u_pm_meter` | 269 чтений/записей страниц PM, sub-index до 30 |
| U12 (потоки) | `u_pm_thread` | два потока внутри DLL: один заблокирован в ожидании ответа, второй шлёт команду — порядок кадров детерминирован (мок «замораживает» ответ до кадра-триггера) |

Расширен мок (`harness.cpp`): настраиваемый список COB-ID с данными в
`GetPDOLastData` (`MockCfg::SetPdoData`); механизм `MockCfg::Hold(hold, release)`
для многопоточного сценария. Исправлена давняя гонка в самом каркасе:
`HexStr()` пользовалась одним статическим буфером, а RX-поток DLL логирует
свои кадры (keep-alive) через ту же функцию — в `api.log` изредка попадали
обрывки `3a 01 40`; буфер стал потоковым.

## 6. Находки

1. **Расхождение реконструкции (исправлено).** `EDS_Load(…, BlockMode=0)`:
   оригинал при запуске фонового потока возвращает **41 = CPM_Processing**
   (`mov eax,0x29` после `call FUN_18000b800`, адрес `0x18000ba77`);
   реконструкция возвращала `0`. Для утилиты это принципиально: она опрашивает
   `EDS_Load` по таймеру, пока код ∈ {40, 41}, то есть ждёт окончания
   конфигурации. С нашей DLL она уходила бы дальше сразу после запуска потока.
   Найдено сценарием `u_eds`; таблица возвращаемых значений — в
   [protocol.md](protocol.md), §7.
2. **`SetFunctionTimeout` до `InitMaster` не действует.** Утилита вызывает его
   перед `InitMaster`, а DLL применяет таймаут только для уже открытого порта
   (`slot < 8` и `g_nodeId != 0xFF`). Итог: при подключении запрошенный
   `Fun_Timeout` (например 3000 мс для 125k) молча игнорируется и до первого
   открытия диалога узлов действует тайм-аут по умолчанию **1000 мс**.
   Подтверждено на оригинале (`u_connect`: «ждали ~1000 мс, просили 3000»).
3. **Задержка доставки событий в ISR.** RX-поток DLL вызывает ISR один раз в
   5 витков цикла, а виток при пустом порте длится до ~40 мс: первый вызов
   ISR — до ~200 мс после события, очередь из N событий разбирается по одному
   за ~200 мс. В `u_isr_queue` два события доходят до ISR за ~0,4 с. Это
   поведение оригинала (и нашей DLL) — таймер утилиты 100 мс его не ускоряет.
4. **Размеры буферов против копирования без границ.** Утилита передаёт
   `byte[8]` под данные PDO, `byte[50]` под имя узла, `ushort[50]` под список
   PDO, `uint[8]` под маппинг, `byte[100]` под SDO — а DLL копирует столько
   байт, сколько прислало устройство, без проверки длины. Устройство,
   ответившее длиннее, переполняет буфер вызывающего (поведение оригинала,
   сохранённое в реконструкции). В тестах ответы мока не выходят за эти
   размеры.

## 6a. Находки на реальном железе (I-7565-CPM на COM3 + GCAN-4056, 1 Мбит, node 1)

Батарея `r_*` (`../test/scenarios_real.cpp`, `run_real.py`) — те же
дифференциальные прогоны против настоящей шины. Две находки, которые мок
принципиально не мог поймать (его статусы-кадры всегда несут статус 0):

1. **Байт статуса устройства в возвращаемом значении.** На операции, которые
   адаптер отклоняет кадром-статусом, оригинал возвращает этот байт
   (9 = NodeErr — узел не добавлен через `AddNode`; 27 = COBIDErr — COB-ID
   не установлен на мастере; 15 = DataEmpty), а не 0. Реконструкция
   возвращала 0 в 11 экспортах: `SDOWriteData`, `NMTGetState`,
   `GetRxPDOID`, `GetTxPDOID`, `PDORemote`, `ReadLastEMCY`, `GetMasterMode`,
   `GetFirmwareVersion`, `GetSYNCID`, `GetEMCYID`, `GetCyclicSYNCInfo`,
   `GetMultiPDOData`; кроме того `PDORemote` не записывал `*DLen` — оригинал
   кладёт туда длину доставки даже для кадра-статуса (то есть 0). Исправлено;
   `SDOReadData`, `GetPDOMapInfo`, `GetPDOLastData` и все `CmdVoid`-функции
   это правило уже соблюдали.
2. **`InitGlobals` должен заполнять `g_nodeId` значением 0xFF** (у
   реконструкции был `memset 0`): после несостоявшегося `InitMaster`
   (рукопожатие сорвалось) реконструкция считала мастер инициализированным —
   `ScanNode`/`ShutdownMaster` уходили в порт вместо отказа
   `CPM_MasterNotInit` (7). На моке не ловилось: там init не падал никогда.

Полевые эффекты, учтённые в каркасе:

- **Bus-off без авторекавери.** Прошивка GCAN-4056 не выходит из bus-off
  сама: перебор неверных скоростей CAN «глушит» узел до перезапуска питания.
  Поэтому `r_probe` перебирает скорости от 1 Мбит вниз, а при известных
  скорости/узле лучше сразу `--baud/--node` (probe пропускается);
- после `ShutdownMaster` адаптер/FTDI не готовы к мгновенному re-open:
  между закрытием и следующим `InitMaster` нужны пауза и повторы (у
  оригинала на сорванном рукопожатии «возвращается» случайный остаток AX —
  его функции фактически `void`, возвращают последний код регистром);
- скан выполняет сам адаптер и занимает больше 300 мс; адаптер отвечает
  статусом 9 на любые SDO/PDO-операции с узлом вне своего списка — то есть
  «поговорить» с узлом по-настоящему можно только после `AddNode`/`EDS_Load`
  (в батарее это делает `r_eds`: SYNC COB-ID 0x80 и RPDO1 0x201 пишутся в
  реальный словарь узла).

Итог стенда: мок 27/27 + железо 7/7 (`r_info`, `r_scan`, `r_sdo`, `r_nmt`,
`r_events`, `r_pdo`, `r_eds`), два прогона подряд без расхождений.

## 7. Что этими сценариями не покрыто

- **Несколько мастеров одновременно** (несколько COM-портов — `Config_List`
  в «Initial Master» это допускает): мок в каркасе один на все порты.
  Нужен мок с состоянием на порт — это отдельная доработка каркаса.
- **Реальные тайминги** страниц: опрос PDO каждые 155/100/500 мс, опрос PM
  каждые 2000 мс; в тестах вызовы идут подряд, без выдержки интервалов.
- **Гонка настоящего `Timer_GetData`**: в утилите тик потока пула может
  пересечься с действиями пользователя; `u_pm_thread` проверяет
  пересечение детерминированно (одно удержание), но не произвольные
  пересечения.
- **Широкие строки в `EDS_Load`**: утилита передаёт ANSI (`char *`), путь
  `wchar_t *` (ветка `wcstombs_s` в DLL) утилитой не используется.
- **Мелкие несоответствия в самой утилите** — годятся как негативные тесты
  (в матрицу не включал): CAN-2019C запускает TPDO3 (`0x1803:5`), но не
  останавливает его; CAN-2026C пишет в DO один бит без read-modify-write;
  CAN-2015C при создании страницы пишет `0x2004:0` с `SubIndex = 0`;
  у `PM_4324A` кнопка «Modify» вообще не подключена (`Click` не назначен), а
  опрос `GetPDOLastData(0x570)` использует константу без `+ node`.

## Приложение A. Как получены исходники

`CPMUtility.exe` — .NET, поэтому Ghidra тут не нужен. Образ `rea-ilspy`
(`../re_scripts/Dockerfile.ilspy`: `mcr.microsoft.com/dotnet/sdk:8.0` +
`ilspycmd` 9.1.0.7988 — версии 10+ требуют более новый SDK):

```bash
cd "vc 64-bit lib"
docker build -f re_scripts/Dockerfile.ilspy -t rea-ilspy:latest re_scripts
docker run --rm -v "$(cygpath -w "$PWD"):/w" rea-ilspy \
  ilspycmd -p -o /w/re_work_utility/out/src /w/re_work_utility/input/CPMUtility.exe
```

`-p` — проект: один `.cs` на тип плюс `.resx` форм. Копия `CPMUtility.exe`
для анализа лежит в `re_work_utility/input/` (файл из корня не изменялся).
