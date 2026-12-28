# Описание API I7565CPM (CANopen-мастер I-7565-CPM)

Аналитический обзор открытого интерфейса реконструированной библиотеки.
Источник: `I7565CPM.h` (декларации), `I7565CPM.cpp` (реализация экспортов),
`Protocol.hpp/.cpp`, `EventHub.hpp/.cpp`, `ReqTable.hpp`, `ProtocolDefs.hpp`,
`Eds.hpp`, `platform/win/ComPort.cpp`. Ничего в коде не менялось.

Смежные документы: [map.md](map.md) — адреса оригинала, [protocol.md](protocol.md) —
формат кадров, [utility_scenarios.md](utility_scenarios.md) — сценарии фирменной утилиты.

---

## Содержание

- [1. Общие сведения](#a-1)
  - [1.1. Контекст CPM_CTX](#a-1-1)
  - [1.2. Параметр BlockMode](#a-1-2)
  - [1.3. Коды возврата](#a-1-3)
- [2. Группы функций](#a-2)
- [3. Дублирующиеся и родственные функции](#a-3)
  - [3.1. Полные дубликаты по коду](#a-3-1)
  - [3.2. «Реальная» и «виртуальная» версия](#a-3-2)
  - [3.3. Обычная и «Fast» версии](#a-3-3)
  - [3.4. Одиночная и пакетная версия](#a-3-4)
  - [3.5. Очередь событий или опрос устройства](#a-3-5)
  - [3.6. Set/Get и Change/Get пары](#a-3-6)
  - [3.7. Пересечение параметров и вложенные вызовы](#a-3-7)
- [4. Замечания к заголовку и интерфейсу](#a-4)
- [5. Типичная последовательность вызовов](#a-5)

### Группы функций

- [G1. Управление контекстом](#a-g1)
- [G2. Инициализация и состояние мастера](#a-g2)
- [G3. Управление узлами](#a-g3)
- [G4. NMT](#a-g4)
- [G5. SDO (клиент)](#a-g5)
- [G6. PDO — обмен данными](#a-g6)
- [G7. PDO — конфигурация](#a-g7)
- [G8. SYNC](#a-g8)
- [G9. EMCY](#a-g9)
- [G10. События: ISR](#a-g10)
- [G11. События: чтение очередей](#a-g11)
- [G12. Slave-режим мастера](#a-g12)

---

<a id="a-1"></a>

## 1. Общие сведения

| Параметр | Значение |
|---|---|
| Интерфейс | чистый C (`extern "C"`), конвенция `CALLBACK` (`__stdcall` на x86, пусто на x64) |
| Всего функций в заголовке | **78**: 76 экспортов оригинальной DLL (ординалы 1–76 в `I7565CPM.def`) + 2 новых функции управления контекстом |
| Тип возврата | почти везде `uint16_t`; два исключения — `SetFunctionTimeout` (`void`) и `GetVersion` (возвращает версию) |
| Первый параметр | `CPM_CTX *Ctx` у всех функций, кроме `GetVersion` и `CreateContext` |
| Версия драйвера | `GetVersion` возвращает `0xCC` = 204 → 2.04 |
| Зависимости заголовка | только `<stdint.h>`; `windows.h` не требуется |

<a id="a-1-1"></a>

### 1.1. Контекст `CPM_CTX`

Непрозрачная структура (`typedef struct CPM_CTX CPM_CTX`). Один контекст = один
COM-порт со всем состоянием мастера (таблицы ожидания PDO/SDO, 7 очередей событий,
ISR, RX-поток, EDS-конфигуратор). В оригинальной DLL это была глобальная таблица
`PORT_TABLE[256]` на 8 слотов; в реконструкции состояние перенесено в контекст.

- Порт привязывается к контексту только в `I7565CPM_InitMaster`; номер порта больше
  нигде не передаётся.
- Вызов почти любой функции до успешного `InitMaster` возвращает `CPM_MasterNotInit` (7).
- Внутри: `ComPort com` (транспорт), `Protocol proto` (фреймер + ядро команды),
  `EdsRunner eds` (фоновая настройка по EDS).

<a id="a-1-2"></a>

### 1.2. Параметр `BlockMode`

Присутствует у 51 функции. Значения: `0` — неблокирующий вызов, `1` — блокирующий.

| Режим | Поведение |
|---|---|
| `BlockMode = 0` | функция отправляет кадр и сразу возвращается с `CPM_Processing` (41). Повторный вызов **той же функции с тем же адресом** (узел/COB-ID) не отправляет новый запрос, а опрашивает уже отправленный: `CPM_Wait` (40) — ответа ещё нет, иначе результат |
| `BlockMode = 1` | функция внутри себя крутит цикл `Sleep(1)` до ответа устройства или таймаута `funcTimeout` (по умолчанию 1000 мс) |

Если устройство ответило статусом `0x28` («(» = команда принята, выполняется), DLL
посылает кадр отмены и продолжает ожидание; при таймауте — `CPM_Timeout` (35).

<a id="a-1-3"></a>

### 1.3. Коды возврата

Успех — `CPM_NoError` (0). Остальные коды делятся на три класса.

**Коды, которые реально возвращает реализация** (`I7565CPM.cpp`, `Protocol.cpp`, `ComPort.cpp`):

| Код | Значение | Кто возвращает |
|---|---|---|
| `CPM_NoError` | 0 | успех |
| `CPM_OpenComErr` | 2 | `InitMaster` — не удалось открыть/настроить COM-порт |
| `CPM_ComPortErr` | 3 | `InitMaster` — номер порта 0 либо сорвалось ASCII-рукопожатие; `CreateContext` — `Ctx == NULL` |
| `CPM_MasterNotInit` | 7 | мастер не инициализирован (порт не открыт или `InitMaster` не завершён) |
| `CPM_NodeErr` | 9 | slave-ISR при `Node == 0` у мастера |
| `CPM_UnknowCmd` | 13 | отмена запроса для класса команд без кадра отмены (пробрасывается из `cancelRequest`) |
| `CPM_CmdReceErr` | 14 | ошибка чтения порта (`ComPort::read`, внутри RX-потока) |
| `CPM_DataEmpty` | 15 | нет данных: очередь событий пуста, PDO/EMCY ещё не приходили, `.seg`-файл не найден |
| `CPM_MemAllocErr` | 16 | не хватило памяти (контекст, `.seg`-файл) |
| `CPM_SegLenErr` | 22 | `SDOReadFile`: `Start` ≥ размера файла; либо переполнение при сборке сегментов |
| `CPM_Abort` | 25 | устройство вернуло SDO-abort |
| `CPM_Timeout` | 35 | истёк `funcTimeout` |
| `CPM_DataLenErr` | 36 | `ResponseMasterSDO`: `Len` вне 1..4 при ответе на чтение |
| `CPM_SendLose` | 38 | `WriteFile` записал меньше байт, чем просили |
| `CPM_SendCmdErr` | 39 | `WriteFile` завершился с ошибкой |
| `CPM_Wait` | 40 | неблокирующий вызов: ответ ещё не получен |
| `CPM_Processing` | 41 | неблокирующий вызов: запрос только что отправлен |

**Коды устройства.** Устройство отвечает байтом статуса; при доставке ответа DLL
возвращает этот байт как код возврата (для команд без данных — вместо 0, для команд
с данными — вместо 0 только если статус ≠ 0). Эти коды в коде библиотеки не
определены — их значения следует смотреть в руководстве к I-7565-CPM.

**Коды из заголовка, которые реализация никогда не возвращает** (объявлены в
`I7565CPM.h`, но в `.cpp` не используются — могут приходить только как байты статуса
устройства): `CPM_MasterFull` (4), `CPM_ConfigErr` (5), `CPM_MasterInitErr` (6),
`CPM_ListenMode` (8), `CPM_NodeExist` (10), `CPM_AddModeErr` (11), `CPM_TxBusy` (12),
`CPM_StatusErr` (18), `CPM_SetGuardErr` (20), `CPM_SetHbeatErr` (21),
`CPM_SegToggleErr` (23), `CPM_SegWriteErr` (24), `CPM_PDOLenErr` (26),
`CPM_COBIDErr` (27), `CPM_PDOInstErr` (28), `CPM_PDODynaErr` (29), `CPM_PDONumErr` (30),
`CPM_PDOSetErr` (31), `CPM_PDOEntryErr` (32), `CPM_SetCobIdErr` (33),
`CPM_CycFullErr` (34), `CPM_LoadEDSErr` (50), `CPM_EDSFormatErr` (51).

**Константы событий NMT** (заполняют `*NMTErrMode` в `GetNMTError`):
`CPM_Node_Guarding_Event` = 1, `CPM_Heartbeat_Event` = 2.

---

<a id="a-2"></a>

## 2. Группы функций

| № | Группа | Кол-во | Функции |
|---|---|---:|---|
| [G1](#a-g1) | Управление контекстом | 2 | CreateContext, DestroyContext |
| [G2](#a-g2) | Инициализация и состояние мастера | 8 | InitMaster, ShutdownMaster, SetFunctionTimeout, GetVersion, GetCANStatus, SetMasterMode, GetMasterMode, GetFirmwareVersion |
| [G3](#a-g3) | Управление узлами | 7 | AddNode, RemoveNode, RemoveAndResetNode, DelayAndResponseTimeout, ScanNode, GetNodeList, EDS_Load |
| [G4](#a-g4) | NMT (состояния, Node Guarding, Heartbeat) | 4 | NMTChangeState, NMTGetState, NMTGuarding, NMTHeartbeat |
| [G5](#a-g5) | SDO (клиент) | 4 | SDOReadData, SDOReadFile, SDOWriteData, SDOAbortTransmit |
| [G6](#a-g6) | PDO — обмен данными | 7 | PDOWrite, PDOWrite_Fast, PDORemote, PDORemote_Fast, SetPDORemotePolling, GetPDOLastData, GetMultiPDOData |
| [G7](#a-g7) | PDO — конфигурация | 13 | GetRxPDOID, GetTxPDOID, InstallPDO, DynamicPDO, RemovePDO, ChangePDOID, GetPDOMapInfo, InstallPDO_List, RemovePDO_List, PDOUseEntry, PDOTxType, PDOEventTimer, PDOInhibitTime |
| [G8](#a-g8) | SYNC | 5 | ChangeSYNCID, SetSYNC_List, GetSYNCID, SendSYNCMsg, GetCyclicSYNCInfo |
| [G9](#a-g9) | EMCY | 4 | ChangeEMCYID, SetEMCY_List, GetEMCYID, ReadLastEMCY |
| [G10](#a-g10) | События: ISR | 14 | 7 пар Install*/Remove*ISR |
| [G11](#a-g11) | События: чтение очередей | 7 | GetBootUpNodeAfterAdd, GetEMCYData, GetNMTError, GetMaster*Event ×4 |
| [G12](#a-g12) | Slave-режим мастера | 3 | ResponseMasterSDO, ResponseMasterPDO, MasterSendBootupMsg |

Итого: 2 + 8 + 7 + 4 + 4 + 7 + 13 + 5 + 4 + 14 + 7 + 3 = **78**.

---

<a id="a-g1"></a>

## G1. Управление контекстом

Добавлены в реконструкции; в оригинальной DLL отсутствуют. В `I7565CPM.def` **не
перечислены** (см. §4, замечание Н1).

### `I7565CPM_CreateContext`
```c
uint16_t I7565CPM_CreateContext(CPM_CTX **Ctx);
```
Создаёт контекст. Возврат: 0 — успех; `CPM_MemAllocErr` (16) — не хватило памяти;
`CPM_ComPortErr` (3) — передан `NULL`.

### `I7565CPM_DestroyContext`
```c
uint16_t I7565CPM_DestroyContext(CPM_CTX *Ctx);
```
Уничтожает контекст: если порт был привязан — останавливает RX-поток, останавливает
EDS-поток, закрывает порт. `NULL` допустим. Всегда возвращает 0.

---

<a id="a-g2"></a>

## G2. Инициализация и состояние мастера

### `I7565CPM_GetVersion` — орд. 1
```c
uint16_t I7565CPM_GetVersion(void);
```
Возвращает версию DLL: `0xCC` (204 → 2.04). Единственная функция без `Ctx`.

### `I7565CPM_SetFunctionTimeout` — орд. 2
```c
void I7565CPM_SetFunctionTimeout(CPM_CTX *Ctx, uint32_t FunTimeout);
```
Таймаут ожидания ответа, мс, на контекст. По умолчанию 1000. Ничего не возвращает;
вызов до `InitMaster` молча игнорируется.

### `I7565CPM_InitMaster` — орд. 3
```c
uint16_t I7565CPM_InitMaster(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                             uint8_t BaudRate, uint8_t BlockMode);
```
| Параметр | Значение |
|---|---|
| `ComPort` | номер COM-порта устройства (1..255); порт всегда открывается на 921600 бод |
| `Node` | 0 — обычный мастер; 1..127 — мастер в slave-режиме (сам имеет node-id и управляем с шины) |
| `BaudRate` | 0..7 → 10k … 1000k бит/с — скорость CAN-шины, передаётся устройству |
| `BlockMode` | см. §1.2 |

Обязателен до всех остальных функций. Последовательность: открыть порт →
ASCII-рукопожатие (`"$00M\0"` → ответ `!007565CPM`, до 10 попыток) → команда
инициализации → старт RX-потока.

Возврат: 0 — мастер готов (в т.ч. при повторном вызове уже инициализированного
мастера); `CPM_OpenComErr` (2) — порт не открылся; `CPM_ComPortErr` (3) — порт 0 либо
не прошло рукопожатие; `CPM_Processing` (41) — неблокирующий вызов, запрос отправлен;
`CPM_Wait` (40) — неблокирующий повторный вызов, ответ ещё не пришёл; иначе — байт
статуса устройства либо `CPM_Timeout` (35).

### `I7565CPM_ShutdownMaster` — орд. 4
```c
uint16_t I7565CPM_ShutdownMaster(CPM_CTX *Ctx);
```
Сбрасывает устройство (`{':',1,0x03}`), останавливает RX-поток, очищяет таблицы
ожидания, записи событий и очереди (кроме очереди BootUp — она переживает Shutdown),
закрывает порт. Всегда блокирующая. Возврат: 0; 7 — не инициализирован; 38/39 — ошибка
записи. Контекст после этого можно инициализировать заново.

### `I7565CPM_GetCANStatus` — орд. 5
```c
uint16_t I7565CPM_GetCANStatus(CPM_CTX *Ctx, uint8_t *bStatus);
```
Состояние ошибок CAN-контроллера устройства. `BlockMode` отсутствует — всегда
блокирующая. При успехе `*bStatus` = байт статуса, возврат 0; иначе статус устройства
или код ошибки. Единственная команда, которая перезапускает ожидание, даже если
предыдущий запрос той же команды ещё не завершён.

### `I7565CPM_SetMasterMode` — орд. 6
```c
uint16_t I7565CPM_SetMasterMode(CPM_CTX *Ctx, uint8_t Mode, uint8_t BlockMode);
```
`Mode`: 0 — обычный режим, 1 — режим прослушивания (listen-only: мастер не шлёт
никаких CANopen-сообщений, только слушает шину).

### `I7565CPM_GetMasterMode` — орд. 7
```c
uint16_t I7565CPM_GetMasterMode(CPM_CTX *Ctx, uint8_t *Mode, uint8_t BlockMode);
```
`*Mode` ← 0 (обычный) или 1 (прослушивание). Возврат по §1.2.

### `I7565CPM_GetFirmwareVersion` — орд. 8
```c
uint16_t I7565CPM_GetFirmwareVersion(CPM_CTX *Ctx, uint16_t *Fir_Ver, uint8_t BlockMode);
```
`*Fir_Ver` ← версия прошивки устройства (little-endian `uint16` из ответа).

---

<a id="a-g3"></a>

## G3. Управление узлами

### `I7565CPM_AddNode` — орд. 10
```c
uint16_t I7565CPM_AddNode(CPM_CTX *Ctx, uint8_t Node, uint8_t AddMode,
                          uint16_t DelayTime, uint16_t ResTimeout, uint8_t BlockMode);
```
Регистрирует slave-узел в мастере (без этого узла нет для NMT/SDO/ISR).

| Параметр | Значение |
|---|---|
| `Node` | 1..127 |
| `AddMode` | 1 — добавить автоматически, 2 — добавить вручную |
| `DelayTime` | пауза, мс, после отправки каждого CAN-сообщения |
| `ResTimeout` | таймаут ответа, мс, для этого узла |

`DelayTime`/`ResTimeout` — те же параметры, что впоследствии меняет
`DelayAndResponseTimeout`. В неблокирующем режиме повторный вызов при статусе «(»
возвращает `CPM_Wait` сразу после отмены.

### `I7565CPM_RemoveNode` — орд. 11
```c
uint16_t I7565CPM_RemoveNode(CPM_CTX *Ctx, uint8_t Node, uint8_t BlockMode);
```
Удаляет узел из мастера; при доставке ответа очищает все записи ожидания этого узла.

### `I7565CPM_RemoveAndResetNode` — орд. 72
```c
uint16_t I7565CPM_RemoveAndResetNode(CPM_CTX *Ctx, uint8_t Node, uint8_t BlockMode);
```
То же, что `RemoveNode`, но перед удалением посылает узлу NMT Reset. Реализация —
общая с `RemoveNode` (`RemoveNodeImpl`), отличается только кодом команды (0x29 против 0x0B).

### `I7565CPM_DelayAndResponseTimeout` — орд. 76
```c
uint16_t I7565CPM_DelayAndResponseTimeout(CPM_CTX *Ctx, uint8_t Node,
                                          uint16_t DelayTime, uint16_t ResTimeout,
                                          uint8_t BlockMode);
```
Меняет задержку и таймаут уже добавленного узла. Driver 2.03 / Firmware 2.02.

### `I7565CPM_ScanNode` — орд. 12
```c
uint16_t I7565CPM_ScanNode(CPM_CTX *Ctx, uint8_t S_Node, uint8_t E_Node,
                           uint8_t *NodeList, uint8_t BlockMode);
```
Сканирует шину в диапазоне `S_Node..E_Node` (если `S_Node > E_Node` или `E_Node == 0` —
весь диапазон 1..127). `NodeList` — буфер **16 байт**, бит `i` байта `j` = узел
`j*8 + i + 1` присутствует. Особенность: ошибка записи в порт игнорируется. В
неблокирующем режиме данные кладутся в `NodeList` при повторном вызове.

### `I7565CPM_GetNodeList` — орд. 13
```c
uint16_t I7565CPM_GetNodeList(CPM_CTX *Ctx, uint8_t *NodeList, uint8_t BlockMode);
```
Тот же формат 16-байтной битовой маски, но для узлов, **добавленных в мастера**
(а не физически присутствующих на шине).

### `I7565CPM_EDS_Load` — орд. 9
```c
uint16_t I7565CPM_EDS_Load(CPM_CTX *Ctx, uint8_t Node, char *FilePath,
                           uint16_t DelayTime, uint16_t ResTimeout, uint8_t BlockMode);
```
Загружает EDS-файл и настраивает узел по нему: `AddNode(…, 2, DelayTime, ResTimeout)` →
NMT Operation → `[1005]` SYNC COB-ID → `[1014]` EMCY COB-ID → RPDO `[1400+i]` /
mapping `[1600+i]` → TPDO `[1800+i]` / mapping `[1A00+i]`. Для каждого PDO вызывается
`InstallPDO_List`. Первая отсутствующая секция `[xxxxsub1]` завершает список (до 512 PDO).

| Параметр | Значение |
|---|---|
| `FilePath` | путь к EDS; если первый или второй байт — `\0`, строка трактуется как широкая (UTF-16) и конвертируется |
| `DelayTime`, `ResTimeout` | передаются в `AddNode` |

Возврат (`BlockMode = 0`): `CPM_Processing` (41) — поток настройки запущен;
`CPM_Wait` (40) — ещё выполняется; затем «липкий» итог: 0 либо код ошибки, который
держится до следующего запуска. Возврат (`BlockMode = 1`): настройка выполняется в
текущем потоке, возвращается итог.

Собственные коды конфигуратора (записываются в статус и возвращаются): `0x32` (50,
`CPM_LoadEDSErr`) — файл не прочитан; `0x33` (51, `CPM_EDSFormatErr`) — нет секции
`[1000]`/`[1005]` либо значение не разбирается. Остальные — коды `AddNode`,
`SetSYNC_List`, `SetEMCY_List`.

---

<a id="a-g4"></a>

## G4. NMT

### `I7565CPM_NMTChangeState` — орд. 14
```c
uint16_t I7565CPM_NMTChangeState(CPM_CTX *Ctx, uint8_t Node, uint8_t State, uint8_t BlockMode);
```
Команда состояния узла: 1 — Operation, 2 — Stop, 128 — Pre-operational, 129 — Reset
node, 130 — Reset communication.

### `I7565CPM_NMTGetState` — орд. 15
```c
uint16_t I7565CPM_NMTGetState(CPM_CTX *Ctx, uint8_t Node, uint8_t *State, uint8_t BlockMode);
```
`*State` ← 4 — Stop, 5 — Operation, 127 — Pre-operational.

### `I7565CPM_NMTGuarding` — орд. 16
```c
uint16_t I7565CPM_NMTGuarding(CPM_CTX *Ctx, uint8_t Node, uint16_t GuardTime,
                              uint8_t LiftTime, uint8_t BlockMode);
```
Запускает Node Guarding: `GuardTime` — период, мс (объект `0x100C`), `LiftTime` —
число пропусков до таймаута (`0x100D`); таймаут = `GuardTime × LiftTime`. По таймауту
возникает событие `CPM_Node_Guarding_Event`. Нельзя совмещать с Heartbeat на одном узле.
В режиме прослушивания — только слушает чужой guarding.

### `I7565CPM_NMTHeartbeat` — орд. 17
```c
uint16_t I7565CPM_NMTHeartbeat(CPM_CTX *Ctx, uint8_t Node, uint16_t ProduceTime,
                               uint16_t ConsumeTime, uint8_t BlockMode);
```
Запускает Heartbeat: `ProduceTime` — период узла (объект `0x1017`), `ConsumeTime` —
таймаут мастера, мс (должен быть больше `ProduceTime`). По таймауту — событие
`CPM_Heartbeat_Event`. В режиме прослушивания протокол не запускает.

---

<a id="a-g5"></a>

## G5. SDO (клиент)

### `I7565CPM_SDOReadData` — орд. 18
```c
uint16_t I7565CPM_SDOReadData(CPM_CTX *Ctx, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                              uint32_t *RDLen, uint8_t *RData, uint8_t BlockMode);
```
Экспedited/segmented чтение объекта словаря. При успехе `*RDLen` = длина, `RData` =
данные. Ответы до 1024 байт копируются в `RData`; большие принимаются сегментами в
файл `0_<node>_<il><ih>_<sub>.seg` в текущем каталоге, тогда `*RDLen` = размер файла,
а сами данные нужно читать через `SDOReadFile`. Если устройство вернуло SDO-abort —
`*RDLen = 4`, `RData` = код abort, возврат `CPM_Abort` (25).

### `I7565CPM_SDOReadFile` — орд. 19
```c
uint16_t I7565CPM_SDOReadFile(CPM_CTX *Ctx, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                              uint32_t Start, uint32_t Len, uint32_t *RDLen, uint8_t *RData);
```
Чтение куска большого SDO-ответа из временного файла: `Start` — смещение, `Len` —
макс. байт, `*RDLen` — фактически прочитано. `BlockMode` отсутствует. Возврат: 0;
`CPM_Wait` (40) — чтение ещё идёт; `CPM_DataEmpty` (15) — файла нет; `CPM_SegLenErr` (22) —
`Start` за концом файла.

> **Замечание.** `SDOReadFile` ищет файл `0_<node>_<Index:04X>_<sub:02X>.seg`, а
> сегментальный приём (`Protocol::onSdoReadSegment`) создаёт `0_<node>_<il><ih>_<sub>.seg`
> — байты индекса в обратном порядке. Это особенность оригинальной DLL; как правило
> файл не находится и функция возвращает 15. Подробнее — `docs/segments.md`,
> `docs/sdo_read_file_verification.md`.

### `I7565CPM_SDOWriteData` — орд. 20
```c
uint16_t I7565CPM_SDOWriteData(CPM_CTX *Ctx, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                               uint32_t TDLen, uint8_t *TData, uint16_t *RDLen, uint8_t *RData,
                               uint8_t BlockMode);
```
Запись `TDLen` байт из `TData` в объект. `*RDLen`/`RData` — ответ устройства (при
обычной записи пустой). SDO-abort → `CPM_Abort` (25), код abort в `RData`.

### `I7565CPM_SDOAbortTransmit` — орд. 21
```c
uint16_t I7565CPM_SDOAbortTransmit(CPM_CTX *Ctx, uint8_t Node, uint16_t Index, uint8_t SubIndex,
                                   uint32_t TData, uint8_t BlockMode);
```
Посылает SDO-abort с кодом `TData` для указанного объекта.

---

<a id="a-g6"></a>

## G6. PDO — обмен данными

Все функции группы адресуют PDO по COB-ID (`Cobid`), а не по узлу.

### `I7565CPM_PDOWrite` — орд. 22
```c
uint16_t I7565CPM_PDOWrite(CPM_CTX *Ctx, uint16_t Cobid, uint8_t Offset, uint8_t DLen,
                           uint8_t *Data, uint8_t BlockMode);
```
Записывает `DLen` байт из `Data` в образ PDO по смещению `Offset` (мастер отправит
PDO по своему типу передачи). Кадр: `{':',DLen+6,0x30,LE16(Cobid),Offset,DLen,данные,0}`.

### `I7565CPM_PDOWrite_Fast` — орд. 73
```c
uint16_t I7565CPM_PDOWrite_Fast(CPM_CTX *Ctx, uint16_t Cobid, uint8_t Offset, uint8_t DLen,
                                uint8_t *Data);
```
То же, но «напрямую»: кадр уходит сразу, без записи ожидания и без подтверждения
(после записи `Sleep(1)`). `BlockMode` отсутствует; возврат 0 либо 38/39. Хвостовой
байт кадра = 1 (назначение не разобрано).

### `I7565CPM_PDORemote` — орд. 23
```c
uint16_t I7565CPM_PDORemote(CPM_CTX *Ctx, uint16_t Cobid, uint8_t *DLen, uint8_t *RData,
                            uint8_t BlockMode);
```
Посылает RTR-запрос и возвращает ответ: `*DLen` = длина, `RData` = данные PDO.

### `I7565CPM_PDORemote_Fast` — орд. 74
```c
uint16_t I7565CPM_PDORemote_Fast(CPM_CTX *Ctx, uint16_t Cobid);
```
Только RTR-запрос, ответ не проверяется. Возврат 0 либо 38/39.

### `I7565CPM_SetPDORemotePolling` — орд. 24
```c
uint16_t I7565CPM_SetPDORemotePolling(CPM_CTX *Ctx, uint8_t PDOCnt, uint16_t *Cobid,
                                      uint16_t PollingTime, uint8_t BlockMode);
```
Список до 125 PDO (`Cobid` — массив `PDOCnt` COB-ID), которые устройство будет
опрашивать по RTR само с минимальным периодом `PollingTime`, мс.

### `I7565CPM_GetPDOLastData` — орд. 25
```c
uint16_t I7565CPM_GetPDOLastData(CPM_CTX *Ctx, uint16_t Cobid, uint8_t *IsNew, uint8_t *DLen,
                                 uint8_t *RData, uint8_t BlockMode);
```
Последние данные PDO: `*IsNew` — 1 пришли новые, 0 старые; `*DLen`, `RData` — данные.
Если данных ещё не было — `CPM_DataEmpty` (15).

### `I7565CPM_GetMultiPDOData` — орд. 26
```c
uint16_t I7565CPM_GetMultiPDOData(CPM_CTX *Ctx, uint8_t PDOCnt, uint16_t *Cobid, uint8_t *IsNew,
                                  uint8_t *DLen, uint8_t *Data, uint8_t BlockMode);
```
Пакетное чтение до 25 PDO (`PDOCnt` > 25 усекается). `IsNew`/`DLen` — массивы по
`PDOCnt` байт, `Data` — данные подряд. Особенность: LEN-байт кадра считается из
исходного, не усечённого `PDOCnt`.

---

<a id="a-g7"></a>

## G7. PDO — конфигурация

### `I7565CPM_GetRxPDOID` / `I7565CPM_GetTxPDOID` — орд. 27, 28
```c
uint16_t I7565CPM_GetRxPDOID(CPM_CTX *Ctx, uint8_t Node, uint8_t *PDO_Cnt, uint16_t *Id_List,
                             uint8_t BlockMode);
uint16_t I7565CPM_GetTxPDOID(CPM_CTX *Ctx, uint8_t Node, uint8_t *PDO_Cnt, uint16_t *Id_List,
                             uint8_t BlockMode);
```
Список COB-ID RPDO (сообщений, принимаемых узлом) / TPDO (отправляемых узлом).
`*PDO_Cnt` = число ID, `Id_List` — буфер `uint16_t` под список. Реализация общая
(`GetPdoIdList`).

### `I7565CPM_InstallPDO` — орд. 29
```c
uint16_t I7565CPM_InstallPDO(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t RxTx,
                             uint16_t PDO_No, uint8_t BlockMode);
```
Регистрирует COB-ID PDO в мастере («Install PDO ID to Master»). `RxTx`: 0 — RxPDO,
1 — TxPDO; `PDO_No` — 0..511.

### `I7565CPM_DynamicPDO` — орд. 30
```c
uint16_t I7565CPM_DynamicPDO(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t RxTx,
                             uint8_t Entry, uint32_t EntryData, uint8_t BlockMode);
```
Записывает одну запись mapping в PDO узла: `Entry` — номер, `EntryData` — значение
(index<<16 | sub<<8 | len). В кадр идёт `Node`, запись ожидания адресуется по `Cobid`.

### `I7565CPM_RemovePDO` — орд. 31
```c
uint16_t I7565CPM_RemovePDO(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t Entry,
                            uint8_t BlockMode);
```
Удаляет запись mapping (`Entry` = 0 — весь PDO).

### `I7565CPM_ChangePDOID` — орд. 32
```c
uint16_t I7565CPM_ChangePDOID(CPM_CTX *Ctx, uint16_t Old_Cobid, uint16_t New_Cobid, uint8_t BlockMode);
```
Меняет COB-ID PDO устройства (`Node` не нужен). Запись ожидания — по новому COB-ID.

### `I7565CPM_GetPDOMapInfo` — орд. 33
```c
uint16_t I7565CPM_GetPDOMapInfo(CPM_CTX *Ctx, uint16_t Cobid, uint16_t *PDONo, uint8_t *RxTx,
                                uint8_t *Tx_Type, uint16_t *Event_Timer, uint8_t *Entry_Cnt,
                                uint32_t *Map_Data, uint8_t BlockMode);
```
Полное описание PDO: номер, направление, тип передачи, event timer, число записей и
массив mapping (`uint32_t[Entry_Cnt]`, буфер — минимум 8 элементов).

### `I7565CPM_InstallPDO_List` — орд. 34
```c
uint16_t I7565CPM_InstallPDO_List(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t RxTx,
                                  uint16_t PDO_No, uint8_t Tx_Type, uint16_t Event_Timer,
                                  uint8_t EntryUse, uint32_t *EntryData, uint8_t BlockMode);
```
Регистрирует в мастере «виртуальный» PDO с mapping, заданным явно (без чтения из
узла). `EntryData` — `uint32_t[EntryUse]`. Основной инструмент, которым пользуется
`EDS_Load`. Единственная функция группы конфигурации PDO, которую вызывает
конфигуратор.

### `I7565CPM_RemovePDO_List` — орд. 35
```c
uint16_t I7565CPM_RemovePDO_List(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t Entry,
                                 uint8_t BlockMode);
```
Удаляет PDO, созданный `InstallPDO_List` (`Entry` = 0 — целиком).

### `I7565CPM_PDOUseEntry` — орд. 36
```c
uint16_t I7565CPM_PDOUseEntry(CPM_CTX *Ctx, uint16_t Cobid, uint8_t Entry, uint8_t BlockMode);
```
Меняет число используемых записей mapping PDO.

### `I7565CPM_PDOTxType` — орд. 37
```c
uint16_t I7565CPM_PDOTxType(CPM_CTX *Ctx, uint16_t Cobid, uint8_t Tx_Type, uint8_t BlockMode);
```
Тип передачи PDO (`0x0600` sub2).

### `I7565CPM_PDOEventTimer` — орд. 38
```c
uint16_t I7565CPM_PDOEventTimer(CPM_CTX *Ctx, uint16_t Cobid, uint16_t Timer, uint8_t BlockMode);
```
Event timer PDO, мс (`0x1800` sub5 для TPDO).

### `I7565CPM_PDOInhibitTime` — орд. 75
```c
uint16_t I7565CPM_PDOInhibitTime(CPM_CTX *Ctx, uint16_t Cobid, uint16_t Time, uint8_t BlockMode);
```
Inhibit time PDO, мс. Driver 2.03 / Firmware 2.02.

---

<a id="a-g8"></a>

## G8. SYNC

### `I7565CPM_ChangeSYNCID` — орд. 39
```c
uint16_t I7565CPM_ChangeSYNCID(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t BlockMode);
```
Меняет COB-ID SYNC узла через устройство (в отличие от `SetSYNC_List`, которая меняет
только список мастера).

### `I7565CPM_SetSYNC_List` — орд. 40
```c
uint16_t I7565CPM_SetSYNC_List(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t BlockMode);
```
Задаёт «виртуальный» SYNC COB-ID в списке мастера — без обращения к узлу. Используется
конфигуратором `EDS_Load`.

### `I7565CPM_GetSYNCID` — орд. 41
```c
uint16_t I7565CPM_GetSYNCID(CPM_CTX *Ctx, uint8_t Node, uint16_t *Cobid, uint8_t BlockMode);
```
`*Cobid` ← SYNC COB-ID узла.

### `I7565CPM_SendSYNCMsg` — орд. 42
```c
uint16_t I7565CPM_SendSYNCMsg(CPM_CTX *Ctx, uint16_t Cobid, uint16_t Timer, uint32_t Times,
                              uint8_t BlockMode);
```
Отправка SYNC: `Timer` — период, мс (0 — стоп либо однократная отправка), `Times` —
число повторов (0 — бесконечно). Одновременно до 5 разных SYNC.

### `I7565CPM_GetCyclicSYNCInfo` — орд. 43
```c
uint16_t I7565CPM_GetCyclicSYNCInfo(CPM_CTX *Ctx, uint16_t *Cobid, uint16_t *Timer,
                                    uint32_t *Times, uint8_t BlockMode);
```
Состояние 5 циклических SYNC: три массива по 5 элементов (`uint16_t`, `uint16_t`,
`uint32_t`). Разбор выполняется при любом статусе — при ошибке массивы заполняются нулями,
а возвращается статус устройства.

---

<a id="a-g9"></a>

## G9. EMCY

### `I7565CPM_ChangeEMCYID` — орд. 44
```c
uint16_t I7565CPM_ChangeEMCYID(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t BlockMode);
```
Меняет COB-ID EMCY у устройства (объект `0x1014`).

### `I7565CPM_SetEMCY_List` — орд. 45
```c
uint16_t I7565CPM_SetEMCY_List(CPM_CTX *Ctx, uint8_t Node, uint16_t Cobid, uint8_t BlockMode);
```
Задаёт «виртуальный» EMCY COB-ID в списке мастера (без узла). Используется `EDS_Load`
(значение из `[1014]`, только 1..0x7FF).

### `I7565CPM_GetEMCYID` — орд. 46
```c
uint16_t I7565CPM_GetEMCYID(CPM_CTX *Ctx, uint8_t Node, uint16_t *Cobid, uint8_t BlockMode);
```
`*Cobid` ← EMCY COB-ID узла.

### `I7565CPM_ReadLastEMCY` — орд. 47
```c
uint16_t I7565CPM_ReadLastEMCY(CPM_CTX *Ctx, uint8_t Node, uint8_t *IsNew, uint8_t *RData,
                               uint8_t BlockMode);
```
Последнее EMCY-сообщение узла: `*IsNew` (1 — новое), `RData` — 8 байт EMCY. Если
EMCY не было — `CPM_DataEmpty` (15). Если установлен `EMCYISR`, `*IsNew` принудительно
равен 0.

---

<a id="a-g10"></a>

## G10. События: ISR

Все 14 функций — тонкие обёртки над двумя внутренними функциями `InstallIsr`/`RemoveIsr`.
Сигнатура колбэка везде `void (*)(void)` — без параметров; данные читаются геттерами
из G11. У одной группы может быть только один ISR: повторная установка возвращает 0,
**не заменяя** ранее установленный.

| Группа | Install | Remove | Ординалы | Требует `Node > 0` |
|---|---|---|---|---|
| BootUp | `I7565CPM_InstallBootUpISR(Ctx, void (*BOOTISR)())` | `I7565CPM_RemoveBootUpISR(Ctx)` | 49, 50 | нет |
| EMCY | `I7565CPM_InstallEMCYISR(Ctx, void (*EMCYISR)())` | `I7565CPM_RemoveEMCYISR(Ctx)` | 51, 52 | нет |
| NMT error | `I7565CPM_InstallNMTErrISR(Ctx, void (*NMTERRISR)())` | `I7565CPM_RemoveNMTErrISR(Ctx)` | 53, 54 | нет |
| Read SDO (к мастеру) | `I7565CPM_InstallReadSDOISR(Ctx, void (*RSDOISR)())` | `I7565CPM_RemoveReadSDOISR(Ctx)` | 57, 58 | **да** |
| Write SDO (к мастеру) | `I7565CPM_InstallWriteSDOISR(Ctx, void (*WSDOISR)())` | `I7565CPM_RemoveWriteSDOISR(Ctx)` | 59, 60 | **да** |
| RxPDO (к мастеру) | `I7565CPM_InstallRxPDOISR(Ctx, void (*RXPDOISR)())` | `I7565CPM_RemoveRxPDOISR(Ctx)` | 61, 62 | **да** |
| Remote PDO (к мастеру) | `I7565CPM_InstallRemotePDOISR(Ctx, void (*REMOTEPDOISR)())` | `I7565CPM_RemoveRemotePDOISR(Ctx)` | 63, 64 | **да** |

Механика: RX-поток складывает события в 7 очередей (по 256 записей, при переполнении
вытесняется старейшее); каждые 5 тиков потока для каждой непустой очереди вызывается
её ISR, если установлен. ISR исполняется в контексте RX-потока библиотеки.

Возврат: 0; `CPM_MasterNotInit` (7); `CPM_NodeErr` (9) — slave-ISR при мастере с `Node == 0`.

---

<a id="a-g11"></a>

## G11. События: чтение очередей

Все геттеры — мгновенные (без `BlockMode`, без обращений к устройству): извлекают один
элемент из очереди. Очередь пуста → `CPM_DataEmpty` (15). `CtxReady` не проверяется —
работают и на неинициализированном контексте (вернут 15).

| Функция | Орд. | Сигнатура | Выход |
|---|---:|---|---|
| `I7565CPM_GetBootUpNodeAfterAdd` | 48 | `(Ctx, uint8_t *Node)` | узел, приславший boot-up |
| `I7565CPM_GetEMCYData` | 55 | `(Ctx, uint8_t *Node, uint8_t *Data)` | узел + 8 байт EMCY |
| `I7565CPM_GetNMTError` | 56 | `(Ctx, uint8_t *Node, uint8_t *NMTErrMode)` | узел + 1 (Guarding) / 2 (Heartbeat) |
| `I7565CPM_GetMasterReadSDOEvent` | 65 | `(Ctx, uint16_t *Index, uint8_t *SubIndex)` | объект, который у мастера читают |
| `I7565CPM_GetMasterWriteSDOEvent` | 66 | `(Ctx, uint16_t *Index, uint8_t *SubIndex, uint8_t *WLen, uint8_t *WData)` | объект + записываемые данные |
| `I7565CPM_GetMasterRemotePDOEvent` | 68 | `(Ctx, uint16_t *CobId)` | COB-ID PDO, который у мастера запрашивают |
| `I7565CPM_GetMasterRxPDOEvent` | 69 | `(Ctx, uint16_t *CobId, uint8_t *WLen, uint8_t *WData)` | принятый PDO |

Очередь BootUp не очищается при `ShutdownMaster`; остальные шесть очищаются.

---

<a id="a-g12"></a>

## G12. Slave-режим мастера (Node > 0)

Работают только если мастер инициализирован с `Node` из 1..127. Позволяют самому
устройству I-7565-CPM отвечать как CANopen-узел на чужие SDO/PDO.

### `I7565CPM_ResponseMasterSDO` — орд. 67
```c
uint16_t I7565CPM_ResponseMasterSDO(CPM_CTX *Ctx, uint8_t ResType, uint16_t Index, uint8_t SubIndex,
                                    uint8_t Len, uint8_t *Data);
```
Ответ на SDO-запрос к мастеру: `ResType` 0 — ответ на чтение (`Len` 1..4), 1 — на
запись (`Len` обязано быть 0, по коду не проверяется). Всегда блокирующая — ждёт
подтверждения устройства. Возврат: 0; `CPM_DataLenErr` (36); 35 — таймаут; 38/39.

### `I7565CPM_ResponseMasterPDO` — орд. 70
```c
uint16_t I7565CPM_ResponseMasterPDO(CPM_CTX *Ctx, uint16_t CobId, uint8_t Len, uint8_t *Data);
```
Ответ на RTR к PDO мастера: `Len` 1..8 байт. Всегда блокирующая, ждёт подтверждения.

### `I7565CPM_MasterSendBootupMsg` — орд. 71
```c
uint16_t I7565CPM_MasterSendBootupMsg(CPM_CTX *Ctx, uint8_t BlockMode);
```
Мастер рассылает boot-up сообщение от своего node-id.

---

<a id="a-3"></a>

## 3. Дублирующиеся и родственные функции

Ниже — функции, которые полностью или частично дублируют друг друга по сигнатуре
и/или поведению. Сгруппированы по типу дублирования.

<a id="a-3-1"></a>

### 3.1. Полные дубликаты по коду (общая реализация, разный код команды)

| Функции | Общая реализация | Разница |
|---|---|---|
| `RemoveNode` ↔ `RemoveAndResetNode` | `RemoveNodeImpl()` | команда 0x0B против 0x29 (второй предварительно сбрасывает узел) |
| `GetRxPDOID` ↔ `GetTxPDOID` | `GetPdoIdList()` | команда 0x15 против 0x16 |
| 7 × `Install*ISR` | `InstallIsr()` | только номер группы и флаг slave-only |
| 7 × `Remove*ISR` | `RemoveIsr()` | только номер группы и флаг slave-only |

<a id="a-3-2"></a>

### 3.2. «Реальная» и «виртуальная» версия одной операции (идентичные сигнатуры)

Заголовок помечает вторые как «(Virtual List)»: они меняют только внутренний список
мастера, не трогая устройство.

| Реальная (через устройство) | Виртуальная (список мастера) | Объект |
|---|---|---|
| `ChangeSYNCID(Node, Cobid)` | `SetSYNC_List(Node, Cobid)` | SYNC COB-ID |
| `ChangeEMCYID(Node, Cobid)` | `SetEMCY_List(Node, Cobid)` | EMCY COB-ID |
| `InstallPDO(Node, Cobid, RxTx, PDO_No)` | `InstallPDO_List(Node, Cobid, RxTx, PDO_No, Tx_Type, Event_Timer, EntryUse, EntryData)` | PDO: `InstallPDO_List` задаёт mapping, тип передачи и event timer явно; `InstallPDO` — только COB-ID, направление и номер |
| `RemovePDO(Node, Cobid, Entry)` | `RemovePDO_List(Node, Cobid, Entry)` | удаление PDO: реального / виртуального |

`InstallPDO_List` можно рассматривать как надмножество `InstallPDO`: при `EntryUse = 0`
он регистрирует PDO без mapping.

<a id="a-3-3"></a>

### 3.3. Обычная и «Fast» версии (Fast = без подтверждения, без `BlockMode`)

| Обычная | Fast | Что отброшено |
|---|---|---|
| `PDOWrite(…, BlockMode)` | `PDOWrite_Fast(…)` | запись ожидания, подтверждение; хвостовой байт 1 вместо 0 |
| `PDORemote(…, *DLen, *RData, BlockMode)` | `PDORemote_Fast(Ctx, Cobid)` | то же; параметр кадра 1 (remote-poll) вместо 0 |

Родственная им `SetPDORemotePolling` — третья форма RTR: пакетный периодический опрос
самим устройством.

<a id="a-3-4"></a>

### 3.4. Одиночная и пакетная версия

| Одиночная | Пакетная | Ограничение пакетной |
|---|---|---|
| `GetPDOLastData(Cobid, …)` | `GetMultiPDOData(PDOCnt, Cobid[], …)` | до 25 PDO за вызов |
| `PDORemote(Cobid, …)` | `SetPDORemotePolling(PDOCnt, Cobid[], …)` | до 125 PDO в списке |

<a id="a-3-5"></a>

### 3.5. Два способа получить одно и то же событие: очередь или опрос устройства

| Из очереди событий (мгновенно, G11) | Опрос устройства (G2–G9) | Событие |
|---|---|---|
| `GetBootUpNodeAfterAdd` (+ `InstallBootUpISR`) | — | boot-up добавленного узла |
| `GetEMCYData` (+ `InstallEMCYISR`) | `ReadLastEMCY(Node, …)` | EMCY-сообщение |
| `GetNMTError` (+ `InstallNMTErrISR`) | — | таймаут Guarding/Heartbeat |

`GetEMCYData` и `ReadLastEMCY` частично пересекаются: первый отдаёт EMCY из всех
очередей по мере прихода, второй — последнее EMCY конкретного узла из устройства.
`ReadLastEMCY` обнуляет `*IsNew`, если установлен `EMCYISR`, — чтобы одна и та же
авария не обрабатывалась дважды.

<a id="a-3-6"></a>

### 3.6. Set/Get и Change/Get пары

| Запись | Чтение | Примечание |
|---|---|---|
| `SetMasterMode` | `GetMasterMode` | режим мастера |
| `NMTChangeState` | `NMTGetState` | состояние узла; коды записи и чтения разные (1/2/128 против 5/4/127) |
| `ChangeSYNCID` / `SetSYNC_List` | `GetSYNCID` | один геттер на оба сеттера |
| `ChangeEMCYID` / `SetEMCY_List` | `GetEMCYID` | один геттер на оба сеттера |
| `InstallPDO` / `InstallPDO_List` / `DynamicPDO` / `PDOUseEntry` | `GetPDOMapInfo` | один геттер на несколько сеттеров |
| `SendSYNCMsg` | `GetCyclicSYNCInfo` | циклические SYNC |

<a id="a-3-7"></a>

### 3.7. Пересечение параметров и вложенные вызовы

- **`AddNode` ↔ `DelayAndResponseTimeout`**: пара `DelayTime`/`ResTimeout` есть в обеих
  функциях. Вторая нужна только чтобы поменять их у уже добавленного узла.
- **`EDS_Load` → `AddNode`**: `EDS_Load` внутри вызывает `AddNode(Node, 2, DelayTime,
  ResTimeout, 1)`, передавая те же параметры. Отдельный вызов `AddNode` перед
  `EDS_Load` не нужен.
- **`EDS_Load` → `SetSYNC_List`, `SetEMCY_List`, `InstallPDO_List`, `NMTChangeState`**:
  конфигуратор полностью построен на публичном API — то же самое можно сделать вручную.
- **`SDOReadData` → `SDOReadFile`**: вторая — продолжение первой для ответов > 1024 байт.
- **`SetFunctionTimeout` ↔ `AddNode.ResTimeout`**: первый — таймаут самой DLL на ожидание
  ответа устройства (для всех команд), второй — таймаут внутри устройства для узла.
  Разные вещи с похожими названиями.
- **`ShutdownMaster` ↔ `DestroyContext`**: второй делает то же самое (плюс освобождение
  памяти контекста); отдельный `ShutdownMaster` перед `DestroyContext` не обязателен.

---

<a id="a-4"></a>

## 4. Замечания к заголовку и интерфейсу (найдено при анализе)

Это наблюдения, а не правки — код не менялся.

| № | Замечание | Где |
|---|---|---|
| Н1 | `CreateContext`/`DestroyContext` объявлены с `I7565CPM_API`, но в `I7565CPM.def` отсутствуют (там 76 имён). При сборке через `.def`-файл с MSVC они не попадут в экспорт; при MinGW (`__declspec(dllexport)`) попадут. Экспорт rebuilt-DLL здесь не проверялся | `I7565CPM.def`, `I7565CPM.h:977–981` |
| Н2 | Комментарий над `InstallEMCYISR` озаглавлен `I7565CPM_InstallRxSDOISR` — копипаст | `I7565CPM.h:821` |
| Н3 | Описание `GetPDOMapInfo` — «Change POD ID» (скопировано из `ChangePDOID`) | `I7565CPM.h:592` |
| Н4 | Описание `InstallPDO_List`: «This function like I7565CPM_InstallPDO_List» — ссылка на самого себя, вероятно имелся в виду `InstallPDO` | `I7565CPM.h:611` |
| Н5 | Параметр `Cobid` у `SetSYNC_List`/`SetEMCY_List` описан как «PDO Cob ID» вместо SYNC/EMCY | `I7565CPM.h:708, 772` |
| Н6 | Комментарий `PDORemote_Fast` перечисляет параметры `DLen`, `Data`, `BlockMode`, которых в сигнатуре нет | `I7565CPM.h:453–461` |
| Н7 | `SetMasterMode`: «1 is listen mode (default)» — «default» написано дважды, по умолчанию всё-таки режим 0 | `I7565CPM.h:166` |
| Н8 | У `SDOReadFile` `RDLen`/`RData` в комментарии без звёздочек, хотя это выходные указатели | `I7565CPM.h:372–373` |
| Н10 | `ScanNode` игнорирует ошибку записи в порт (`ignoreWriteErr = true`) — единственная функция с таким поведением | `I7565CPM.cpp:471` |
| Н11 | `GetCANStatus` — единственная функция с ожиданием ответа, но без параметра `BlockMode` (всегда блокирующая); аналогично `SDOReadFile`, `GetBootUpNodeAfterAdd` и геттеры событий — но те не ждут устройства | `I7565CPM.h:159` |
| Н12 | Имя `.seg`-файла, которое ищет `SDOReadFile`, не совпадает с именем, которое создаёт приём сегментов (порядок байтов индекса) — особенность оригинала, см. G5 | `I7565CPM.cpp:575, 1324`; `Protocol.cpp:321, 336` |
| Н13 | `EDS_Load`: для узкой строки `memcpy(path, FilePath, strlen(FilePath))` без добавления NUL — терминатор в буфере не пишется явно (особенность оригинала) | `I7565CPM.cpp:1587` |
| Н14 | 22 кода ошибок из заголовка не возвращаются реализацией (перечень в §1.3) — могут приходить только как статусы устройства | `I7565CPM.h:51–91` |
| Н15 | `EDS_Load` — единственный экспорт, вызывающий другие экспорты: `AddNode`, `NMTChangeState`, `SetSYNC_List`, `SetEMCY_List` и `InstallPDO_List` (до 512 RPDO + 512 TPDO), все с `BlockMode = 1` | `I7565CPM.cpp:1713–1785` |

---

<a id="a-5"></a>

## 5. Типичная последовательность вызовов

```
CreateContext
  └─ SetFunctionTimeout            (опционально, до InitMaster игнорируется)
  └─ InitMaster(Ctx, Com, Node, Baud, 1)
       ├─ AddNode / EDS_Load        (для каждого slave-узла)
       ├─ NMTChangeState(…, 1)      (перевести в Operation)
       ├─ InstallPDO / InstallPDO_List
       ├─ NMTGuarding / NMTHeartbeat
       ├─ Install*ISR               (опционально)
       │   цикл обмена:
       │     SDOWriteData / SDOReadData
       │     PDOWrite / PDORemote / GetPDOLastData / GetMultiPDOData
       │     SendSYNCMsg
       │     Get*Data / Get*Event / GetNMTError   (разбор очередей)
       ├─ ShutdownMaster
DestroyContext
```
