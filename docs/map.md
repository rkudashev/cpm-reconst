# Карта соответствия: I7565CPM.dll (оригинал) ↔ I7565CPM_reconstructed

Справочник для чтения оригинала в Ghidra/дизассемблере рядом с реконструкцией.
`VA` — виртуальные адреса оригинала (ImageBase `0x180000000`; в Ghidra это те же
адреса функций). Источники данных:

- PE-таблица экспортов оригинала (`pefile`);
- полный список функций образа: `re_work/out/functions.txt` (229 функций);
- декомпиляция: `re_work/out/decompiled.c` (76 экспортов + 33 внутренние `FUN_`);
- комментарии `оригинал FUN_…` в `I7565CPM.cpp`.

Имена всех 76 экспортов и их ординалы воспроизведены 1:1 (файл
`I7565CPM.def`); адреса в rebuilt-DLL, разумеется, иные (mingw, своя раскладка).

Независимая проверка прототипов — фирменная утилита `CPMUtility.exe`
(декларирует 70 из 76 экспортов; 0 расхождений с `I7565CPM.h`): её сценарии
использования и тесты по ним — в [utility_scenarios.md](utility_scenarios.md).

## 1. Экспортируемые функции (76)

Все реализованы одноимёнными `WORD CALLBACK I7565CPM_*` в `I7565CPM.cpp`.
Колонка «§» — секция исходника: §1 контекст, §2 RX-поток, §3 экспорты,
§4 ISR/очереди, §5 EDS; протокол разнесён по файлам (контракты — `*.hpp`,
реализация — одноимённые `*.cpp`; шаблон Queue остался header-only):
словарь — `ProtocolDefs`, записи — `ReqTable`, события — `EventHub`,
ядро команды — `Protocol`.

| Орд. | Функция | VA (оригинал) | § |
|-----:|---------|---------------|---|
| 1 | I7565CPM_GetVersion | 0x1800016C0 || 3 |
| 2 | I7565CPM_SetFunctionTimeout | 0x1800016D0 || 3 |
| 3 | I7565CPM_InitMaster | 0x18000BBE0 || 3 |
| 4 | I7565CPM_ShutdownMaster | 0x180003B20 || 3 |
| 5 | I7565CPM_GetCANStatus | 0x180003990 || 3 |
| 6 | I7565CPM_SetMasterMode | 0x180003F50 || 3 |
| 7 | I7565CPM_GetMasterMode | 0x180004180 || 3 |
| 8 | I7565CPM_GetFirmwareVersion | 0x1800043E0 || 3 |
| 9 | I7565CPM_EDS_Load | 0x18000B870 || 5 |
| 10 | I7565CPM_AddNode | 0x180004650 || 3 |
| 11 | I7565CPM_RemoveNode | 0x1800048B0 || 3 |
| 12 | I7565CPM_ScanNode | 0x180005050 || 3 |
| 13 | I7565CPM_GetNodeList | 0x180005230 || 3 |
| 14 | I7565CPM_NMTChangeState | 0x180005420 || 3 |
| 15 | I7565CPM_NMTGetState | 0x180005640 || 3 |
| 16 | I7565CPM_NMTGuarding | 0x180005870 || 3 |
| 17 | I7565CPM_NMTHeartbeat | 0x180005AA0 || 3 |
| 18 | I7565CPM_SDOReadData | 0x180005CD0 || 3 |
| 19 | I7565CPM_SDOReadFile | 0x180001710 || 3 |
| 20 | I7565CPM_SDOWriteData | 0x180005FC0 || 3 |
| 21 | I7565CPM_SDOAbortTransmit | 0x180006300 || 3 |
| 22 | I7565CPM_PDOWrite | 0x180006540 || 3 |
| 23 | I7565CPM_PDORemote | 0x1800068A0 || 3 |
| 24 | I7565CPM_SetPDORemotePolling | 0x180006BC0 || 3 |
| 25 | I7565CPM_GetPDOLastData | 0x180006E00 || 3 |
| 26 | I7565CPM_GetMultiPDOData | 0x1800070D0 || 3 |
| 27 | I7565CPM_GetRxPDOID | 0x180007440 || 3 |
| 28 | I7565CPM_GetTxPDOID | 0x1800076E0 || 3 |
| 29 | I7565CPM_InstallPDO | 0x180007980 || 3 |
| 30 | I7565CPM_DynamicPDO | 0x180007BD0 || 3 |
| 31 | I7565CPM_RemovePDO | 0x180007E10 || 3 |
| 32 | I7565CPM_ChangePDOID | 0x180008040 || 3 |
| 33 | I7565CPM_GetPDOMapInfo | 0x180008270 || 3 |
| 34 | I7565CPM_InstallPDO_List | 0x180008560 || 3 |
| 35 | I7565CPM_RemovePDO_List | 0x180008810 || 3 |
| 36 | I7565CPM_PDOUseEntry | 0x180008A50 || 3 |
| 37 | I7565CPM_PDOTxType | 0x180008C80 || 3 |
| 38 | I7565CPM_PDOEventTimer | 0x180008EB0 || 3 |
| 39 | I7565CPM_ChangeSYNCID | 0x180009310 || 3 |
| 40 | I7565CPM_SetSYNC_List | 0x180009540 || 3 |
| 41 | I7565CPM_GetSYNCID | 0x180009770 || 3 |
| 42 | I7565CPM_SendSYNCMsg | 0x1800099D0 || 3 |
| 43 | I7565CPM_GetCyclicSYNCInfo | 0x180009C00 || 3 |
| 44 | I7565CPM_ChangeEMCYID | 0x180009EA0 || 3 |
| 45 | I7565CPM_SetEMCY_List | 0x18000A0D0 || 3 |
| 46 | I7565CPM_GetEMCYID | 0x18000A300 || 3 |
| 47 | I7565CPM_ReadLastEMCY | 0x18000A560 || 3 |
| 48 | I7565CPM_GetBootUpNodeAfterAdd | 0x180001D50 || 4 |
| 49 | I7565CPM_InstallBootUpISR | 0x1800018E0 || 4 |
| 50 | I7565CPM_RemoveBootUpISR | 0x180001930 || 4 |
| 51 | I7565CPM_InstallEMCYISR | 0x180001970 || 4 |
| 52 | I7565CPM_RemoveEMCYISR | 0x1800019C0 || 4 |
| 53 | I7565CPM_InstallNMTErrISR | 0x180001A00 || 4 |
| 54 | I7565CPM_RemoveNMTErrISR | 0x180001A50 || 4 |
| 55 | I7565CPM_GetEMCYData | 0x180001DD0 || 4 |
| 56 | I7565CPM_GetNMTError | 0x180001E60 || 4 |
| 57 | I7565CPM_InstallReadSDOISR | 0x180001A90 || 4 |
| 58 | I7565CPM_RemoveReadSDOISR | 0x180001AF0 || 4 |
| 59 | I7565CPM_InstallWriteSDOISR | 0x180001B40 || 4 |
| 60 | I7565CPM_RemoveWriteSDOISR | 0x180001BA0 || 4 |
| 61 | I7565CPM_InstallRxPDOISR | 0x180001BF0 || 4 |
| 62 | I7565CPM_RemoveRxPDOISR | 0x180001C50 || 4 |
| 63 | I7565CPM_InstallRemotePDOISR | 0x180001CA0 || 4 |
| 64 | I7565CPM_RemoveRemotePDOISR | 0x180001D00 || 4 |
| 65 | I7565CPM_GetMasterReadSDOEvent | 0x180001EF0 || 4 |
| 66 | I7565CPM_GetMasterWriteSDOEvent | 0x180001F80 || 4 |
| 67 | I7565CPM_ResponseMasterSDO | 0x18000A850 || 4 |
| 68 | I7565CPM_GetMasterRemotePDOEvent | 0x180002070 || 4 |
| 69 | I7565CPM_GetMasterRxPDOEvent | 0x180002100 || 4 |
| 70 | I7565CPM_ResponseMasterPDO | 0x18000AA40 || 4 |
| 71 | I7565CPM_MasterSendBootupMsg | 0x180003D20 || 3 |
| 72 | I7565CPM_RemoveAndResetNode | 0x180004B60 || 3 |
| 73 | I7565CPM_PDOWrite_Fast | 0x1800067A0 || 3 |
| 74 | I7565CPM_PDORemote_Fast | 0x180006AF0 || 3 |
| 75 | I7565CPM_PDOInhibitTime | 0x1800090E0 || 3 |
| 76 | I7565CPM_DelayAndResponseTimeout | 0x180004E20 || 3 |

Примечания к отдельным экспортам:

- `InitMaster` (0x18000BBE0) — единственный экспорт в MFC-хвосте образа:
  компоновщик вставил его (742 Б) между FUN_18000bac0 и кластером
  MFC-thunks (0x18000BED0+); тело анализировалось отдельно;
- `EDS_Load` (0x18000B870) — вход EDS-конфигуратора, дальше цепочка `FUN_18000b800`
  → поток `FUN_18000b7a0` → тело `FUN_18000abe0` (см. §2 и `dis_eds.asm`);
- `CheckResponse` и `CancelRequest` экспортами **не являются**, но в реконструкции
  оставлены глобальными (`WORD`, без `static`) для симметрии с оригиналом.

## 2. Внутренние функции оригинала (FUN_ → реконструкция)

«Размер» — из `functions.txt`, удобно для быстрого поиска функции в Ghidra.

| FUN_ | Размер | Роль в оригинале | В реконструкции |
|------|-------:|------------------|-----------------|
| FUN_180001000 | 8 | MFC-заглушка (аксессор модуля/theApp) | — (MFC не переносилось) |
| FUN_180001010 | 634 | инициализация глобального состояния (PROCESS_ATTACH) | конструкторы `Protocol` (Protocol.cpp), `EventHub` (EventHub.cpp), `ReqTable` (ReqTable.cpp) |
| FUN_180001290 | 990 | опрос записи ответа: Wait / '(' / доставка / таймаут | `Protocol::checkResponse` (Protocol.cpp) |
| FUN_180001670 | 72 | остановка RX-потока | `Protocol::stopRx` (Protocol.cpp) → `Thread::kill` (Thread.cpp); [отступление от оригинала] TerminateThread заменён кооперативной остановкой (requestStop+join) |
| FUN_1800021e0 | 92 | инициализация EDS-дескриптора: `path[0x100]` без NUL, `size = 0` | `EdsInit` (Eds.cpp) |
| FUN_180002240 | 329 | чтение EDS-файла в память (MFC `CFile`: Open/GetLength/Read + malloc) | `EdsLoadFile` (Eds.cpp) |
| FUN_180002390 | 304 | поиск значения `[секция]`→`ключ` в EDS-файле | аналог — `EdsGetValue` (Eds.cpp) |
| FUN_1800024c0 | 633 | разбор значения EDS: `$NODEID` (любой регистр), `N+$NODEID`, `0x…`/десятичное; 0 — ок, `0x33` — ошибка | аналог — `EdsParseValue` (Eds.cpp) |
| FUN_180002740 | 100 | остановка потока EDS-конфигуратора | `EdsRunner::killThread` (Eds.cpp); остановка — кооперативная (см. FUN_180001670) |
| FUN_1800027b0 | 51 | конструктор `CI7565CPMApp`: `CWinApp()`, `timeBeginPeriod(1)` (IAT 0x18000E1F0), `InitGlobals` | начало §11: `timeBeginPeriod` + `InitGlobals` в `DllMain` |
| FUN_1800027f0 | 116 | запись в COM (`':'`-кадр) | `ComPort::write` (platform/<ОС>/ComPort.cpp) |
| FUN_180002870 | 113 | чтение из COM | `ComPort::read` (platform/<ОС>/ComPort.cpp) |
| FUN_1800028f0 | 71 | закрытие COM-порта | `ComPort::close` (platform/<ОС>/ComPort.cpp) |
| FUN_180002940 | 473 | открытие COM (921600 8N1) + SetCommState/Timeouts | `ComPort::open` (platform/<ОС>/ComPort.cpp) |
| FUN_180002b20 | 3 | пустая функция (`ret`) | — |
| FUN_180002b50 | 2179 | диспетчер кадров `':'` (статус/данные/события/сегменты) | `Protocol::onFrame`, `Protocol::onSdoReadSegment` (Protocol.cpp) + `EventHub::fire` (EventHub.cpp) |
| FUN_1800033e0 | 270 | отмена незавершённого запроса (кадр `0x60`) | `Protocol::cancelRequest` (Protocol.cpp) |
| FUN_1800034f0 | 165 | keep-alive `{':',1,0x40}` раз в 5 циклов | `Protocol::sendKeepAlive` (Protocol.cpp) |
| FUN_1800035a0 | 922 | RX-поток: сборка кадров из потока байт + ISR-диспетчер | `Protocol::runRx` (Protocol.cpp) целиком: цикл + `assembleFrames`/`tick`, `EventHub::fireIsr` |
| FUN_180003940 | 80 | запуск RX-потока | `Protocol::startRx` (Protocol.cpp) → `std::thread` (Thread.cpp); ComPort — пассивный транспорт |
| FUN_18000abe0 | 2998 | тело EDS-конфигуратора ([1000]/[1005]/[1008+]→PDO) | `ConfigureFromEDS` §5 (см. `dis_eds.asm`) |
| FUN_18000b7a0 | 90 | поток EDS-конфигуратора (берёт delay/timeout/path из `g_edsParam`) | `EdsThreadProc` §5 |
| FUN_18000b800 | 107 | старт потока конфигуратора: `CreateThread(FUN_18000b7a0)`, `g_syncStatus[slot]='('` | async-ветка `EDS_Load` §5 |
| FUN_18000bac0 | 72 | рукопожатие: `$00M\0` → `!007565CPM`, до 10 попыток (Sleep 10/5 мс) | inline-часть `InitMaster` §3 |

«Инлайн» в двух последних строках доказывается адресами: между
`FUN_180002b50` (+2179 Б → 0x1800033E0) и `FUN_1800033e0`, а также внутри
`FUN_1800035a0` (+922 Б → 0x18000393A) других функций нет — длина тел
покрывает целиком `FireEvent`/`OnSdoReadSegment`/`FireIsr`.

## 3. Функции реконструкции без отдельного FUN в оригинале

Выделены из повторявшегося кода для читаемости; поведение идентично (проверено
матрицей 14/14).

| В реконструкции | Где в оригинале |
|-----------------|-----------------|
| `put_le16/32`, `get_le16/32`, `buildFrame` (Protocol.cpp) | inline `mov`-последовательности сборки кадров |
| `ReqTable::pdo`/`sdo` (ReqTable.cpp) | inline-формулы индексации `g_pdo`/`g_sdo` |
| `markPending` + ядро команды `Protocol` (Protocol.cpp) | общий код всех экспортов; в оригинале размотан копиями внутри каждой (экспортные тела 450–700 Б) |
| `EventHub::fire` (EventHub.cpp), `Protocol::onSdoReadSegment` (Protocol.cpp) | инлайн внутри `FUN_180002b50` (см. выше) |
| `EventHub::fireIsr` (EventHub.hpp) | инлайн в `FUN_1800035a0` |
| `EdsInit` (Eds.cpp) | FUN_1800021e0 |
| `EdsLoadFile` (Eds.cpp) | FUN_180002240 |
| `EdsGetValue` §10 | FUN_180002390 |
| `EdsParseValue` §10 | FUN_1800024c0 |
| `EdsInstallPdo` (I7565CPM.cpp) | инлайн внутри `FUN_18000abe0` (тело 2998 Б покрывает [1000]/[1005]/[1014] и оба PDO-цикла) |

## 4. Остаток образа: CRT/MFC-обвязка (~120 функций)

Из 229 функций образа (`functions.txt`) на протокол работают 76 экспортов и
23 внутренние `FUN_` из §2. Остальные — инфраструктура VS2008/MFC, в
реконструкции заменённая чистым Win32 и потому не имеющая потактного
аналога:

- **MFC-каркас**: `InternalDllMain`/`RawDllMain`/`DllMain` @0x18000C2D4,
  `AfxWinInit`/`AfxTermThread`/`AFX_MODULE_STATE`/`AFX_MAINTAIN_STATE2`,
  заглушки методов `CWinApp`/`CFile` (тела по 6 Б — импортные thunks);
  FUN_18000ba90/bed0/c620/c318 из этого кластера (`FUN_18000bac0` —
  рукопожатие `InitMaster`, перенесено в §2);
- **CRT-стартап**: `_CRT_INIT`, `__DllMainCRTStartup`, `atexit`/`_onexit`,
  `__security_init_cookie`/`__report_gsfailure`, `eh_vector_destructor_iterator`,
  unwind-хелперы (`Unwind@…`, `__GSHandlerCheckCommon`), FUN_18000cc74/
  cf18/d131/d1c0/d200;
- семантика `DLL_PROCESS_ATTACH` оригинала (конструктор приложения:
  `timeBeginPeriod(1)` + `InitGlobals` + выделение 5,3 МБ записей) воспроизведена
  напрямую в `DllMain` §11 — промежуточные MFC-слои не переносились.

## 5. Глобальные данные

Адреса и раскладка глобального состояния оригинала — отдельная карта в
[protocol.md §7](protocol.md) (таблицы `.data`: `g_port`, `g_pdo`, `g_sdo`,
очереди событий, ISR-таблица, EDS-параметры). Комментарии `@0x1800…` в
`I7565CPM.cpp` ссылаются на те же адреса.
