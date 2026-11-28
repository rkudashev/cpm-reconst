# Протокол обмена I7565CPM.dll ↔ I-7565-CPM (виртуальный COM-порт)

Документация протокола, восстановленная реверс-инжинирингом `I7565CPM.dll`
v2.0.4.0 (x64, VS2008/MFC). Все данные подтверждены декомпиляцией (Ghidra)
и точечной дизассемблировкой (capstone). Рабочая реализация — см.
[`../I7565CPM.cpp`](../I7565CPM.cpp); карта соответствия функций оригинала
(FUN_18xxxxxx ↔ реконструкция) — [map.md](map.md).

---

## 1. Общая схема

```
+-------------------+  виртуальный COM   +---------------+       CAN
|  Приложение       |  921600 8N1        |  I-7565-CPM   | <=====> шина
|  (I7565CPM.dll)   | <================> |  прошивка     |
|  RX-поток DLL     |   кадры ':'/LEN    |  CANopen M    |
+-------------------+                    +---------------+
```

DLL реализует CANopen-мастера: вся логика (PDO-таблицы, SDO-каналы,
heartbeat/guarding, очереди событий) находится в DLL, прошивка устройства
выступает шлюзом «последовательный порт ↔ CAN». На каждый открытый COM-порт
выделяется **слот** (0..7, максимум 8 одновременных портов).

### 1.1 Открытие порта

- `CreateFileA("\\\\.\\COM%d", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL)` — порт нумеруется с 1.
- Таймауты: `ReadIntervalTimeout = MAXDWORD`, `ReadTotalTimeout* = 0`,
  `WriteTotalTimeoutConstant = 100`, остальные 0.
- `DCB`: **921600 бод** (константа `0xE1000`), 8 бит, без чётности, 1 стоп-бит.
  Параметр `BaudRate` функции `InitMaster` (0..7 ⇒ 10k..1000k) передаётся
  **устройству** в команде инициализации, скорость USB-CDC всегда 921600.
- После открытия DLL посылает ASCII-рукопожатие и ждёт до 10 попыток
  (Sleep 10 мс, затем по 5 мс):

```
PC  -> "$00M\0"           (5 байт, включая завершающий NUL)
DEV -> "!007565CPM\r..."  (проверяются первые 10 байт: '!','0','0','7','5','6','5','C','P','M')
```

### 1.2 Слоты и таблицы состояний

Номер COM-порта (1..255) → запись `PORT[256]` (шаг 32 байта):

| Смещение | Тип    | Значение                                    |
|---------:|--------|---------------------------------------------|
| `+0x00`  | `u8`   | slot — номер слота (0..7; `8` = порт закрыт)|
| `+0x08`  | `HANDLE` | hCom                                     |
| `+0x10`  | `HANDLE` | hRxThread (поток приёма DLL)             |
| `+0x18`  | `u8`   | portNo — копия номера порта (параметр RX-потока) |

Оригинальные адреса: `PORT @ 0x180012AD0`, `g_nodeId[8] @ 0x180530578`
(node-id мастера или `0xFF` = слот свободен), `g_funcTimeout[8] @ 0x180530580`
(таймаут функций, по умолчанию 1000 мс, меняется `SetFunctionTimeout`),
`g_openCount @ 0x180530570`.

---

## 2. Формат кадров

Обе стороны используют одинаковый формат:

```
+------+------+---------------------+
| 0x3A |  LEN |  PAYLOAD[LEN]       |
|  ':' |      |                     |
+------+------+---------------------+
```

`LEN` — длина полезной нагрузки в байтах; полный кадр = `LEN + 2` байта.
RX-поток DLL читает до 512 байт за раз, собирает кадры по состоянию
(`':'` найден → частичный кадр → склейка), при 10 неудачных чтениях подряд
сбрасывает сборщик.

### 2.1 Команда (PC → устройство)

```
PAYLOAD = { CLASS, id, параметры... }
```

- **16-битные поля команд передаются little-endian** (COB-ID, индексы,
  таймеры и т.д.). Исключение — ответы SDO-чтения (см. §5).
- `id` для классов 1..42 — **node-id мастера** (`g_nodeId[slot]`),
  для классов 0x30..0x3A — **COB-ID** (16-бит).

### 2.2 Ответ-статус (устройство → PC)

```
LEN == 4 (классы 1..42 и 0x40+):  { CLASS|0x80, id, x, STATUS }
LEN == 5 (классы 0x30..0x3A):     { CLASS|0x80, id16, x, STATUS }  STATUS = payload[4]
```

### 2.3 Ответ-данные (устройство → PC)

```
{ CLASS, id, x, данные... }   — старший бит CLASS сброшен
```

DLL записывает данные в буфер записи ожидания, `STATUS = 0`.

---

## 3. Записи ожидания и коды статуса

Каждый запрос регистрируется в записи ожидания (24 байта):

```c
struct REQ_REC {          // g_pdo:  0x180434570, [8 слотов][42 класса][128 id]
    u32   flag;           // 1 = запрос отправлен, ждём ответ
    u32   t0;             // GetTickCount() отправки
    u32   len;            // длина принятых данных
    u8    status;         // см. таблицу ниже
    u8    pad[3];
    u8   *buf;            // буфер данных (malloc), < 0x400 байт
};                        // g_sdo:  0x180014DB0, [8][11 каналов 0x30..0x3A][2047]
                          //   записи те же; id-индекс = COB-ID
```

Таблицы событий (классы 0x40..0x42), 12 байт:

```c
struct EVT_REC {          // 0x180014C90, [8 слотов][3], индекс slot*3+(класс-0x40)
    u32   flag;
    u32   t0;
    u8    status;         // +8
    u8    data;           // +9
    u8    pad[2];
};
```

### 3.1 Семантика `status` (CheckResponse)

| status      | поведение                                                                  |
|-------------|----------------------------------------------------------------------------|
| `0xFF`      | пусто: если `GetTickCount() - t0 < timeout` → вернуть `CPM_Wait` (40); иначе сброс записи → `CPM_Timeout` (35) |
| `0x28` `'('`| устройство ещё обрабатывает: сбросить status в `0xFF`, если в окне таймаута → `CPM_Processing` (41); иначе → `CPM_Timeout` |
| иное        | **доставка**: `*pStatus = status`, `*pLen = len`, `memcpy(pData, buf, len)` при `0 < len < 0x400`, буфер освобождается → `0` |

Коды `CPM_Wait` (40 = `'('`) и `CPM_Processing` (41) численно совпадают с
ASCII-символами статусов прошивки — это не случайность, а convenience оригинала.

Общий шаблон ожидающих функций (block-режим): цикл
`CheckResponse → 0 и status != '(' → выход; Processing → CancelRequest; Wait → Sleep(1); Timeout → выход`.

### 3.2 Коды ошибок DLL (из I7565CPM.h)

| Код | Константа | Смысл (где встречается) |
|----:|-----------|--------------------------|
| 0 | `CPM_NoError` | успех |
| 2 | `CPM_OpenComErr` | CreateFile/SetCommState/SetCommTimeouts не удался |
| 3 | `CPM_ComPortErr` | port == 0; рукопожатие не прошло |
| 4 | `CPM_MasterFull` | уже 8 открытых портов |
| 7 | `CPM_MasterNotInit` | порт не инициализирован (`g_nodeId[slot] == 0xFF`) |
| 9 | `CPM_NodeErr` | slave-ISR при node-id == 0 (обычный мастер) |
| 14 | `CPM_CmdReceErr` | ReadFile не удался / 0 байт; рукопожатие не подтверждено |
| 15 | `CPM_DataEmpty` | очередь событий пуста / нет .seg-файла |
| 16 | `CPM_MemAllocErr` | malloc не удался (запись ответа) |
| 22 | `CPM_SegLenErr` | принято больше данных, чем объявлено в сегментном чтении |
| 35 | `CPM_Timeout` | таймаут ожидания ответа |
| 38 | `CPM_SendLose` | WriteFile записал не все байты |
| 39 | `CPM_SendCmdErr` | WriteFile не удался |
| 40 | `CPM_Wait` | ответ ещё не пришёл (окно таймаута активно) |
| 41 | `CPM_Processing` | устройство ответило `'('` — выполняет команду |
| 0x32 (50) | `CPM_LoadEDSErr` | EDS: файл не прочитан (конфигуратор) |
| 0x33 (51) | `CPM_EDSFormatErr` | EDS: нет секции `[1000]` (конфигуратор) |

Остальные статусы устройства передаются вызывающему коду «как есть» через
возвращаемое значение.

### 3.3 Отмена запроса (CancelRequest)

Посылается сразу после каждой команды (очищает «зависший» предыдущий запрос)
и при получении `CPM_Processing`:

```
классы 1..42 и 0x40..0x48:  ':' 03 60 <CLASS> <id_lo>          (5 байт)
классы 0x30..0x39:          ':' 04 60 <CLASS> <id_lo> <id_hi>  (6 байт)
```

Возвращаемое значение (пробрасывается вызывающими): 0 при успешной записи
кадра; результат `ComWrite` (38/39) при ошибке записи; **CPM_UnknowCmd (13)**
для классов без кадра отмены (0x2B..0x2F, 0x3A, 0x3B..0x3F, 0x49). В двух
последних случаях (ошибка записи, класс без отмены) сбрасывается запись
таблицы `g_pdo` по формуле `(slot*42 + CLASS)*128 + id` независимо от типа
класса (особенность оригинала).

### 3.4 Keep-alive

RX-поток каждые 5 итераций (≈5 мс + время чтения) посылает:

```
':' 01 40       (3 байта)
```

Ответ не ожидается. Также на каждой 5-й итерации проверяются очереди событий
и вызываются установленные ISR (см. §6).

---

## 4. Таблица команд

Нотация: `LE16(x)` — 16-бит little-endian, `LE32(x)` — 32-бит LE.
«Запись» — где ставится `flag=1` и откуда забирается ответ.
`n=node` — идентификатор записи = node-id мастера, `cob` — COB-ID.

| CLASS | Функция | PAYLOAD команды (после LEN) | LEN | Запись |
|------:|---------|------------------------------|----:|--------|
| 0x02 | `InitMaster` | `02, Node, BaudRate(0..7)` | 3 | `g_pdo[s][02][n]` |
| 0x03 | `ShutdownMaster` | `03` | 1 | — |
| 0x05 | `GetFirmwareVersion` | `05` | 1 | `g_pdo[s][05][n]` |
| 0x06 | `SetMasterMode` | `06, Mode` | 2 | `g_pdo[s][06][n]` |
| 0x07 | `GetMasterMode` | `07` | 1 | `g_pdo[s][07][n]` |
| 0x08 | `ScanNode` | `08, S_Node, E_Node` | 3 | `g_pdo[s][08][0]` |
| 0x09 | `GetNodeList` | `09` | 1 | `g_pdo[s][09][0]` |
| 0x0A | `AddNode` | `0A, Node, AddMode, LE16(Delay), LE16(ResTimeout)` | 7 | `g_pdo[s][0A][Node]` |
| 0x0B | `RemoveNode` | `0B, Node` | 2 | `g_pdo[s][0B][Node]` |
| 0x0C | `NMTGuarding` | `0C, Node, LE16(GuardTime), LiftTime` | 5 | `g_pdo[s][0C][Node]` |
| 0x0D | `NMTHeartbeat` | `0D, Node, LE16(Produce), LE16(Consume)` | 6 | `g_pdo[s][0D][Node]` |
| 0x0E | `NMTChangeState` | `0E, Node, State` | 3 | `g_pdo[s][0E][Node]` |
| 0x0F | `NMTGetState` | `0F, Node` | 2 | `g_pdo[s][0F][Node]` |
| 0x10 | `SDOReadData` | `10, Node, LE16(Index), Sub` | 5 | `g_pdo[s][10][Node]` |
| 0x11 | `SDOWriteData` | `11, Node, LE16(Index), Sub, LE16(TDLen), TData[TDLen]` | 7+TDLen | `g_pdo[s][11][Node]` |
| 0x12 | `SDOAbortTransmit` | `12, Node, LE16(Index), Sub, LE32(AbortCode)` | 9 | `g_pdo[s][12][Node]` |
| 0x13 | `InstallPDO` | `13, Node, LE16(Cobid), RxTx, LE16(PDO_No)` | 7 | `g_pdo[s][13][Node]` |
| 0x14 | `RemovePDO` | `14, Node, LE16(Cobid), Entry` | 5 | `g_pdo[s][14][Node]` |
| 0x15 | `GetRxPDOID` | `15, Node` | 2 | `g_pdo[s][15][Node]` |
| 0x16 | `GetTxPDOID` | `16, Node` | 2 | `g_pdo[s][16][Node]` |
| 0x17 | `ChangeSYNCID` | `17, Node, LE16(Cobid)` | 4 | `g_pdo[s][17][Node]` |
| 0x18 | `ChangeEMCYID` | `18, Node, LE16(Cobid)` | 4 | `g_pdo[s][18][Node]` |
| 0x19 | `GetSYNCID` | `19, Node` | 2 | `g_pdo[s][19][Node]` |
| 0x1A | `GetEMCYID` | `1A, Node` | 2 | `g_pdo[s][1A][Node]` |
| 0x1B | `ReadLastEMCY` | `1B, Node` | 2 | `g_pdo[s][1B][Node]` |
| 0x1C | `InstallPDO_List` | `1C, Node, LE16(Cobid), RxTx, LE16(PDO_No), TxType, LE16(EventTimer), EntryUse, map[EntryUse]×LE32` | 11+4·EntryUse | `g_pdo[s][1C][Node]` |
| 0x1D | `RemovePDO_List` | `1D, Node, LE16(Cobid), Entry` | 5 | `g_pdo[s][1D][Node]` |
| 0x1E | `SetSYNC_List` | `1E, Node, LE16(Cobid)` | 4 | `g_pdo[s][1E][Node]` |
| 0x1F | `SetEMCY_List` | `1F, Node, LE16(Cobid)` | 4 | `g_pdo[s][1F][Node]` |
| 0x20 | `GetCyclicSYNCInfo` | `20` | 1 | `g_pdo[s][20][0]` |
| 0x23 | `SetPDORemotePolling` | `23, PDOCnt, Cobids[PDOCnt]×LE16, LE16(PollingTime)` | (n+2)·2 | `g_pdo[s][23][0]` |
| 0x24 | `GetMultiPDOData` | `24, PDOCnt(≤25), Cobids×LE16` | (n+1)·2 ⚠ | `g_pdo[s][24][0]` |
| 0x27 | `GetCANStatus` | `27, 00` | 2 | `g_pdo[s][27][n]` (id TX = 0!) |
| 0x29 | `RemoveAndResetNode` | `29, Node` | 2 | `g_pdo[s][29][Node]` |
| 0x2A | `DelayAndResponseTimeout` | `2A, Node, LE16(Delay), LE16(ResTimeout)` | 6 | строка 0x2A (пересекает границу слотов) |
| 0x30 | `PDOWrite` | `30, LE16(Cobid), Offset, DLen, Data[DLen], 0x00` | 6+DLen | `g_sdo[s][0][cob]` |
| 0x30 | `PDOWrite_Fast` ⚠ | `30, LE16(Cobid), DLen, Offset, Data[DLen], 0x01` | 6+DLen | — (без записи) |
| 0x31 | `PDORemote` | `31, LE16(Cobid), 0x00` | 4 | `g_sdo[s][1][cob]` |
| 0x31 | `PDORemote_Fast` | `31, LE16(Cobid), 0x01` | 4 | — |
| 0x32 | `ChangePDOID` | `32, LE16(OldCobid), LE16(NewCobid)` | 5 | `g_sdo[s][2][new]` |
| 0x33 | `DynamicPDO` | `33, Node, LE16(Cobid), RxTx, Entry, LE32(EntryData)` | 10 | `g_sdo[s][3][cob]` |
| 0x34 | `PDOUseEntry` | `34, LE16(Cobid), Entry` | 4 | `g_sdo[s][4][cob]` |
| 0x35 | `PDOTxType` | `35, LE16(Cobid), TxType` | 4 | `g_sdo[s][5][cob]` |
| 0x36 | `PDOEventTimer` | `36, LE16(Cobid), LE16(Timer)` | 5 | `g_sdo[s][6][cob]` |
| 0x37 | `GetPDOMapInfo` | `37, LE16(Cobid)` | 3 | `g_sdo[s][7][cob]` |
| 0x38 | `GetPDOLastData` | `38, LE16(Cobid)` | 3 | `g_sdo[s][8][cob]` |
| 0x39 | `SendSYNCMsg` | `39, LE16(Cobid), LE16(Timer), LE32(Times)` | 9 | `g_sdo[s][9][cob]` |
| 0x3A | `PDOInhibitTime` | `3A, LE16(Cobid), LE16(Time)` | 5 | ⚠ отмена вернёт 13, функция не ждёт |
| 0x41 | `ResponseMasterSDO` | `41, CMD, LE16(Index), Sub, Data[Len]` | 9 | evt[s][1] |
| 0x42 | `ResponseMasterPDO` | `42, LE16(CobId), Len, Data[Len]` | 4+Len | evt[s][2] |
| 0x49 | `MasterSendBootupMsg` | `49` | 1 | ⚠ отмена вернёт 13, функция не ждёт |

⚠ — особенность/баг оригинала, см. §8.

`RxTx`: 0 = RPDO, 1 = TPDO. `PDO_No`: 0..511. `Entry`: 0 = весь PDO.
Команды `PDOWrite_Fast`/`PDORemote_Fast` после успешной записи выполняют
`Sleep(1)` и не ждут подтверждения.

---

## 5. Форматы ответов с данными

### 5.1 SDO-чтение (класс 0x10)

Обычный ответ (LEN кадра ≤ ~10):

```
[0x10][Node][FLAG][IdxHi][IdxLo][Sub][DATA...]
```

- `FLAG & 0x80` — SDO abort: `DATA` начинается с 4-байтного abort-кода;
  функция возвращает `*RDLen = 4`, `*RData = abort-код`.
- иначе `*RDLen = len - 4` (отрезается заголовок FLAG+Idx+Sub), данные → `RData`.

Индекс в ответе идёт **big-endian** (`IdxHi,IdxLo`) — в отличие от команд.
Маркер (3-й байт полезной нагрузки, после Class и Node) НЕ равен 0x00 и не
' A' для обычного (экспедиторного) ответа; сегментный приём узнаётся по
`p[3] == 'A'` (первый) или `p[3] == 0` (продолжение).

**Сегментированный приём** (общая длина > 1024 байт): каждый сегмент

```
[0x10][Node][x]['A'|0x00][IdxHi][IdxLo][Sub][LE32(Total)][DATA...]
```

- `'A'` (0x41) — первый сегмент (создаётся приёмник), `0x00` — последующие.
- DLL принимает сегменты, запрашивая продолжение кадром `':' 02 22 <node>`
  (4-й байт — **node**, не класс), пока накопленная длина не станет `Total`;
  при превышении — `CPM_SegLenErr`.
- Если `Total < 0x400` — данные накапливаются в памяти; иначе каждый сегмент
  дописывается во временный файл **`"%d_%d_%02X%02X_%02X.seg"`**
  = (slot, узел, `IdxLo`, `IdxHi`, Sub) — заметьте: slot (не порт!) и байты
  индекса в обратном порядке.
- `I7565CPM_SDOReadFile` ищет файл `%d_%d_%04X_%02X.seg` =
  (порт, узел, Index, SubIndex) — из-за «slot ≠ порт» и переставленных
  байтов имена не совпадают никогда ⇒ `CPM_DataEmpty` (см. §8 п.10).

### 5.2 Прочие ответы

| Класс | Формат данных ответа |
|------:|----------------------|
| 0x05 | `[LE16(FirmwareVersion)]` |
| 0x07 | `[Mode]` |
| 0x08 | 16 байт: бит i — узел i+1 присутствует |
| 0x09 | 16 байт: битовая карта добавленных узлов |
| 0x0F | `[State]` (4=Stop, 5=Operational, 127=Pre-op) |
| 0x15/0x16 | список COB-ID: `n/2` слов LE16 |
| 0x19/0x1A | `[LE16(Cobid)]` |
| 0x1B | `[IsNew][EMCY 8 байт]`; `IsNew == 0xFF` — данных нет; при установленном EMCY ISR DLL принудительно возвращает `IsNew = 0` |
| 0x20 | 5 записей `{LE16(Cobid), LE16(Timer), LE32(Times)}` |
| 0x24 | `[n][IsNew[n]][DLen[n]][Data...]` (тройные массивы для запрошенных COB-ID) |
| 0x27 | первые `len` байт → `*bStatus` (интересен первый байт) |
| 0x31 | PDO-данные ( целиком → `RData`, `*DLen = len`) |
| 0x37 | `[LE16(PDONo)][RxTx][TxType][LE16(EventTimer)][EntryCnt][map[EntryCnt]×LE32]` |
| 0x38 | `[FLAG][PDO data...]`; `FLAG == 0xFF` — данных нет |

### 5.3 Кадры событий класса 0x40

```
[0x40][x][y][MASK][поля в порядке битов MASK]   — маска в p[3], поля с p[4]
```

| Бит | Константа (`enum EvtMask`) | Событие | Поля (в кадре) |
|----:|----------------------------|---------|----------------|
| 0x40 | `EVTM_BOOTUP` | BootUp | `Node` (1 байт) |
| 0x20 | `EVTM_EMCY` | EMCY | `Node`, `data[8]` — 9 байт (см. квирк геттера ниже) |
| 0x10 | `EVTM_NMTERR` | NMT-error | `Node`, `Mode` (2 байта) |
| 0x08 | `EVTM_READSDO` | SDO-чтение к мастеру | `pad, LE16(Index), Sub` (4 байта) |
| 0x04 | `EVTM_WRITESDO` | SDO-запись к мастеру | `Len`, данные `Len` байт (внутри: `x, LE16(Index), Sub, DATA...` — первый байт данных геттером пропускается) |
| 0x02 | `EVTM_REMOTEPDO` | Remote-PDO к мастеру | `LE16(CobId)` |
| 0x01 | `EVTM_RXPDO` | Rx-PDO к мастеру | `LE16(CobId), Len, DATA[Len]` |

Маска также сохраняется в записи `evt[slot][0x40]` (`status=0`, `data=mask`).

Квирки геттеров (оригинал): FireEvent копирует поля в очередь «как есть»,
а геттеры читают их со смещениями — для EMCY узлом считается **первый**
байт поля, данные — остальные 8; для WriteSDO индекс/сабиндекс берутся с
байта 1 (`d[1..2]`/`d[3]`), данные — с `d[4]`.

---

## 6. Очереди событий и ISR

Кадры 0x40 раскладываются в **глобальные** кольцевые очереди по 256 записей
(счётчики `u8`, при переполнении tail догоняет head):

| Очередь | Запись (упаковано) | ISR |
|---------|--------------------|-----|
| BootUp | `{slot, node}` (2 Б) | `InstallBootUpISR` |
| EMCY | `{slot, node, data[8]}` (10 Б) | `InstallEMCYISR` |
| NMTErr | `{slot, node, mode}` (3 Б) | `InstallNMTErrISR` |
| ReadSDO | `{slot, pad, LE16(Index), Sub}` (5 Б) | `InstallReadSDOISR` (только slave-режим) |
| WriteSDO | `{slot, Len, d[9]}` (10 Б) | `InstallWriteSDOISR` (slave) |
| RemotePDO | `{slot, LE16(CobId)}` (3 Б) | `InstallRemotePDOISR` (slave) |
| RxPDO | `{slot, LE16(CobId), Len, d[8]}` (12 Б) | `InstallRxPDOISR` (slave) |

`Get*`-функции снимают элемент с tail, затем восстанавливают номер COM-порта
поиском `PORT[i].slot == сохранённый slot` по всем 256 записям. Если очередь
пуста или слот не найден — `CPM_DataEmpty (15)`. Элемент при этом уже снят.

ISR вызываются из RX-потока DLL (не из контекста приложения!) каждые ~5 мс
при непустой очереди. Порядок проверки: BootUp → EMCY → NMTErr → ReadSDO →
WriteSDO → RemotePDO → RxPDO.

Ответы slave-режима мастера (`ResponseMasterSDO/PDO`, node > 0) тоже ждут
подтверждения устройства — через записи `evt[slot][0x41]` и `evt[slot][0x42]`
соответственно.

---

## 7. Конфигурация по EDS-файлу (`I7565CPM_EDS_Load`)

Поток (фоновый при `BlockMode=0`, синхронно при `BlockMode=1`) выполняет:

1. `AddNode(port, node, 2 /*вручную*/, DelayTime, ResTimeout, 1)`.
2. Проверка секции `[1000] DefaultValue` — отсутствие → `g_syncStatus = 0x33`.
3. `NMTChangeState(port, node, 1)` — запуск узла.
4. `[1005] DefaultValue` → `SetSYNC_List(port, node, cobid)` — обязательна;
   `$NODEID+0x80` разворачивается в `0x80 + node`.
5. `[1014] DefaultValue` → `SetEMCY_List(...)` — необязательна, значение 1..0x7FF.
6. Цикл i = 0..0x1FF: секции **`[1400+i]`** (RPDO): `sub1` = COB-ID (не 0,
   < 0x800), `sub2` = transmission type (по умолч. 0xFF), `sub0` = число
   mapping-записей (≥9 или отсутствие → 0 записей), `subN` (1..cnt) = LE32
   mapping-значения. → `InstallPDO_List(..., RxTx=0, PDO_No=i+1, ..., Block=1)`.
7. Цикл i = 0..0x1FF: секции **`[1800+i]`** (TPDO): то же + `sub5` = event
   timer (по умолч. 0) → `InstallPDO_List(..., RxTx=1, ...)`.

Код результата сохраняется в `g_syncStatus[slot]`: `0` — готово,
`0x28 ('(')` — выполняется, `0x32` — файл не прочитан, `0x33` — нет `[1000]`,
иначе — код ошибки одной из вызванных функций. Значение парсится функцией
с поддержкой `$NODEID`/`$nodeid` + сложение node-id после `+`
(hex при префиксе `0x`, иначе десятичное).

---

## 8. Особенности и баги оригинала (сохранены в реконструкции)

Нумерация ведётся с учётом ревизии после дифференциального тестирования
(см. `../test/`): прежние пункты «№1 GetPDOMapInfo cob+1» и «№2 свап
Offset/DLen в PDOWrite_Fast» оказались ошибкой чтения декомпиляции —
подтверждено трафиком оригинала, этих багов нет.

1. **`CancelRequest` без кадра отмены** — для классов вне диапазонов
   (1..0x2A, 0x30..0x39, 0x40..0x48), т.е. для 0x2B..0x2F, **0x3A**,
   0x3B..0x3F, **0x49**, кадр не шлётся, запись всё равно сбрасывается по
   формуле `g_pdo` (чужая таблица!), а функция возвращает **CPM_UnknowCmd
   (13)**. Все вызывающие пробрасывают этот код как есть ⇒
   `PDOInhibitTime` и `MasterSendBootupMsg` возвращают 13 сразу после
   отправки команды (ответ устройства игнорируется).
2. **`GetMultiPDOData`** — LEN-байт кадра вычисляется из исходного `PDOCnt`,
   а копируются только `min(PDOCnt,25)` COB-ID (при PDOCnt > 25 кадр
   объявляет лишние байты — рассинхронизация потока).
3. **`ShutdownMaster`** — сбрасывает **все** очереди событий (общие для всех
   портов), кроме счётчиков BootUp.
4. **`GetCANStatus`** — единственная функция, которая помечает запись без
   предпроверки `flag == 1` (перезапускает запрос); TX `id = 0`, но запись
   адресуется node-id мастера.
5. **`AddNode`, pre-check ветка** — при доставке возвращается **байт
   статуса**; при `CPM_Processing` — отмена и возврат `CPM_Wait` (40)
   (остальные функции продолжают цикл ожидания); Wait+non-block → 40.
6. **`ScanNode`/`GetCyclicSYNCInfo`** — результат `ComWrite` не проверяется.
7. **EDS путь без NUL** — ANSI-путь копируется `memcpy` без завершающего
   NUL: последующий вызов с более коротким именем оставляет «хвост»
   предыдущего ⇒ файл не находится (`EDS_Load → 50`). Статус `g_syncStatus`
   «липкий»: читается до `KillSyncThread` и возвращается при следующих
   вызовах, пока не будет выполнена новая конфигурация.
8. `DelayAndResponseTimeout` (класс 0x2A) использует строку класса 42,
   т.е. последнюю строку слота `s`, которая линейно совпадает со строкой 0
   слота `s+1` (формула `(s*42 + 0x2A)*128 + id`).
9. `GetVersion` возвращает `0xCC = 204` (версия 2.04).
10. **Сегментированный SDO** — запрос продолжения `{':',2,0x22,node}`
    (4-й байт — node, не класс); временный файл
    `%d_%d_%02X%02X_%02X.seg` строится из **(slot, node, il, ih, sub)**,
    а `SDOReadFile` ищет `%d_%d_%04X_%02X.seg` от (порт, node, Index, Sub)
    ⇒ имена **никогда не совпадают**: `SDOReadFile` после сегментного чтения
    всегда возвращает `CPM_DataEmpty` (15). Данные из памяти (total < 0x400)
    не выдаются вовсе.
11. **События 0x40** — маска в `p[3]`, поля с `p[4]`; геттер EMCY трактует
    поля как **[узел][8 байт данных]** (первый байт — узел), геттер WriteSDO
    пропускает первый байт данных (idx = d[1..2], sub = d[3], данные = d[4..]).
12. **`ResponseMasterSDO`** — `ResType=0` и `Len ∉ 1..4` → **CPM_DataLenErr
    (36)** (не молчаливый выход).
13. **TX-формат «глобальных» запросов** — 0x05/0x07 (LEN=1) и 0x06
    (`06, Mode`, LEN=2) передаются **без байта узла**; запись ожидания при
    этом адресуется node-id мастера, поэтому при node ≠ 0 ответ устройства
    (id=0) не сопоставляется. Аналогично `ChangePDOID` (0x32) — кадр без id,
    `DynamicPDO` (0x33) — id = параметр Node, запись/отмена по Cobid.
14. **non-block отправка** — большинство функций после успешной посылки
    возвращают **CPM_Processing (41)** (AddNode — 41, SDOWriteData — 0,
    ScanNode/GetNodeList — 41); доставка со статусом ≠ 0 возвращает этот
    статус; `SDOReadData` при SDO-abort возвращает **CPM_Abort (25)**;
    `GetPDOLastData` при флаге 0xFF — **CPM_DataEmpty (15)**;
    `SDOWriteData` помечает запись (ответ доставляется, RDLen=0).

---

## 9. Хронология типичного обмена

```
PC                                    DEV
|-- ':' 03 02 05 03            ->     |  InitMaster(node=5, baud=3)
|  (запись [s][02][5].flag=1)         |
|<- 82 05 xx 28                       |  статус '(' — принято, выполняется
|-- ':' 03 60 02 05            ->     |  CancelRequest
|<- 82 05 xx 00                       |  готово
|  CheckResponse -> 0, status 0       |
|                                     |
|-- ':' 01 40                  ->     |  keep-alive (каждые ~5 мс)
|                                     |
|-- ':' 05 10 05 00 0A 01      ->     |  SDOReadData(node=5, idx=0x0A00, sub=1)
|<- 90 05 00 0A 01 04 12 34 56 78     |  [flag=0][idx_hi=0A][idx_lo=00][sub=01][данные]
|  *RDLen = len-4 = 4, RData=12345678 |
```

---

## 10. Сводка оригинальных глобальных структур

| Адрес | Размер | Содержимое |
|-------|-------:|------------|
| `0x180012AD0` | 256×32 Б | таблица портов (см. §1.2) |
| `0x180012AA8` | 40 Б | `CRITICAL_SECTION` (создаётся, но не используется) |
| `0x1800121B0` | 8×0x106 Б | параметры EDS: `path[0x100], slot, node, delay16, timeout16` |
| `0x180014AD0..C88` | 7×8×8 Б | ISR: RemotePDO, RxPDO, WriteSDO, ReadSDO, NMTErr, EMCY, BootUp (шаг группы 0x40) |
| `0x180014C90` | 32×12 Б | записи событий 0x40..0x42 (+8 записей-заполнителей за границей [8][3]) |
| `0x180014DB0` | 8×11×2047×24 Б | записи ожидания SDO-каналов |
| `0x180434570` | 8×42×128×24 Б | записи ожидания PDO-классов |
| `0x180530570` | 4 Б | счётчик открытых портов |
| `0x180530578` | 8 Б | `g_nodeId[8]` (0xFF = свободен) |
| `0x180530580` | 8×4 Б | `g_funcTimeout[8]` (по умолчанию 1000) |
| `0x180530572..77` | 6 Б | tail/head очередей BootUp, EMCY, NMTErr |
| `0x1805305A0..532EB0` | — | кольцевые очереди событий (BootUp, EMCY, NMTErr, ReadSDO, WriteSDO, RemotePDO, RxPDO — по 256 записей) |
| `0x1805332B0` | 8×2 Б | `g_syncStatus[8]` (EDS-конфигуратор) |
| `0x1805332C0` | 8×8 Б | `g_syncThread[8]` |

Суммарный объём ≈ 5,3 МБ — точно соответствует `VirtualSize` секции `.data`
оригинальной DLL (5 380 960 байт).
