# Дифференциальное тестирование I7565CPM.dll vs I7565CPM_rebuilt.dll

Каркас подменяет виртуальным устройством (мок прошивки I-7565-CPM) COM-порт,
через который работает DLL, прогоняет сценарий на **обеих** DLL и сравнивает:

- `log.api.log` — коды возврата каждого вызова API и выходные буферы;
- `log.dev.log` — **все кадры шины** (':'/LEN) с обеих сторон, по строке на кадр.

Совпадение обоих логов = побайтно одинаковое поведение DLL (возвраты, буферы,
трафик). Keep-alive кадры `': 01 40'` и строка `== dll:` нормализуются.

## Состав

| Файл | Назначение |
|------|------------|
| `harness.h/.cpp` | IAT-хуки (CreateFileA/ReadFile/WriteFile/CloseHandle/SetCommState/GetCommState/SetCommTimeouts → виртуальный девайс), мок прошивки, логи |
| `scenarios.cpp` | 27 сценариев: 14 базовых (init, sdo_rw, sdo_processing, sdo_timeout, seg_read, pdo_fast, pdo_info, node_mgmt, pdo_config, sync_misc, events, slave_resp, eds, err_paths) + 13 `u_*` из фирменной утилиты CPMUtility.exe (см. `../docs/utility_scenarios.md`) |
| `compare.py` | сравнение пары логов (используется и отдельно, и из run_all.py) |
| `run_all.py` | матрица: сценарии × {оригинал, реконструкция}; сравнение — в docker-образе `book-ocr` (python 3.12), т.к. локальный python 3.4 |
| `../eds/` | реальные EDS-файлы (GCAN-4056, MK523), копируются в рабочий каталог сценариев с «eds» в имени (`eds`, `u_eds`) |

## Запуск

```bash
# сборка (docker, rea-mingw) — DLL и каркас.
# .def обязателен: без него mingw нумерует экспорты по алфавиту,
# а оригинал использует свои ординалы (GetVersion=@1, InitMaster=@3, ...)
cd "vc 64-bit lib"
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" rea-mingw bash -c '
  x86_64-w64-mingw32-g++ -shared -DI7565CPM_API_EXPORTS -O1 -o I7565CPM_reconstructed/I7565CPM_rebuilt.dll I7565CPM_reconstructed/I7565CPM.cpp I7565CPM_reconstructed/I7565CPM.def -lwinmm -static-libgcc
  x86_64-w64-mingw32-g++ -O1 -std=c++14 -o I7565CPM_reconstructed/test/testharness.exe I7565CPM_reconstructed/test/harness.cpp I7565CPM_reconstructed/test/scenarios.cpp -static-libgcc -static-libstdc++'

# матрица (Git Bash; testharness.exe — Windows-PE, выполняется на хосте)
cd I7565CPM_reconstructed/test
py -I run_all.py            # все 27 сценариев
py -I run_all.py eds init   # подмножество
py -I run_all.py u_eds      # только сценарии из утилиты: перечислить по имени
```

Итог: `==== итог: 27/27 сценариев совпадают ====`. Логи прогонов остаются в
`test_runs/<сценарий>_<orig|new>/` для разбора расхождений. Полная матрица
идёт ~30 с (в `u_scan`, `u_addnode`, `u_connect` есть намеренные ожидания
таймаутов).

## Покрытие

- рукопожатие, слоты, повторный `InitMaster`, ошибки до/после инициализации;
- SDO: экспедиционные чтения (4/1 Б), abort (→ `CPM_Abort`), запись (с
  MarkPending), abort-transmit; статус `'('` + cancel + досыл; non-block (→41);
  таймауты; сегментированный приём и квирк имени `.seg`-файла (→15);
- PDO: write/write_fast/remote/remote_fast, map info, last data (в т.ч. 0xFF →
  15), multi-PDO, polling, Rx/Tx PDO ID;
- узлы: scan, node list, AddNode (в т.ч. pre-check и `'('`), NMT, remove;
- конфигурация PDO/SYNC/EMCY (16 функций), InstallPDO_List;
- SendSYNCMsg, GetCyclicSYNCInfo, GetCANStatus (перезапуск), BootUp (→13),
  установка/снятие ISR (в т.ч. отказ при node=0 → 9);
- события 0x40 (все 7 типов) + геттеры очередей (в т.ч. квирки EMCY/WSDO);
  ReadLastEMCY с EMCY-ISR (IsNew→0);
- slave-режим (node>0): ResponseMasterSDO/PDO + подтверждения, Len=0 → 36;
- EDS: реальные файлы `MK523.eds` и `GCAN-4056-230811.eds` (полная
  последовательность конфигурации), «липкий» путь/статус (→50);
- **сценарии из утилиты CPMUtility.exe** (`u_*`, буквальные вызовы, буферы и
  коды-ожидания 40/41 как в ней; источник — `../docs/utility_scenarios.md`):
  - подключение мастера: 8 скоростей, ISR после init, ошибка init и повтор,
    `SetFunctionTimeout` до `InitMaster` (игнорируется → таймаут 1000 мс);
  - неблокирующие `ScanNode(0,0)`, `AddNode`, `EDS_Load` с опросом по таймеру:
    `41 → 40 … → 0`, зависание `'('` → 35, `EDS_Load` без файла → 50;
  - чтение объекта узла после добавления (имя `0x1008`, карты, SYNC/EMCY,
    Rx/Tx PDO + map info), 12-шаговый «Test Slave Object»;
  - вкладки NMT/SYNC/EMCY/SDO/RxPDO/TxPDO во всех вариантах кнопок;
  - `GetNMTError`/`GetEMCYData` **внутри ISR** (колбэк из RX-потока DLL);
  - страницы устройств CAN-20xxC и PM-xxxx-CPS: TDLen 1/2/4, sub-index до 30,
    `GetPDOLastData` для COB-ID `0x180/0x280/0x380/0x480 + node`, `0x570`;
  - два потока внутри DLL (`u_pm_thread`): один заблокирован в ожидании
    ответа, второй шлёт команду.

Настройки мока для `u_*`: `MockCfg::SetPdoData(...)` — COB-ID, для которых
`GetPDOLastData` отдаёт данные (по умолчанию `0x185`); `MockCfg::Hold(hold,
release)` — мок не отвечает на запрос класса `hold`, пока не придёт (и не
будет отменён) запрос класса `release`: так порядок кадров двух потоков не
зависит от планировщика, а `heldActive` говорит сценарию, что второй поток
уже заблокирован внутри DLL.

`HexStr()` использует потоковый буфер: RX-поток DLL логирует свои кадры
(keep-alive, запрос следующего сегмента) через ту же функцию параллельно с
основным потоком. Внутри одного потока буфер по-прежнему один — два вызова
`HexStr` в одном `ApiLog` до печати затрут друг друга.

## Известные ограничения

- тайминги (Sleep/GetTickCount) не логируются — сравниваются только коды
  возврата, буферы и порядок кадров; единственное исключение — `u_connect`
  печатает длительность ожидания с точностью до секунды (1000 против 3000 мс);
- не тестируются сценарии с одновременными портами (слоты 1..7 — мок один на
  все порты) и рассинхрон потока при PDOCnt > 25 (задокументирован, §8 п.2);
- многопоточность покрыта одним детерминированным пересечением
  (`u_pm_thread`), а не произвольными наложениями вызовов;
- ответы мока не выходят за размеры буферов утилиты (`byte[8]`, `byte[50]`):
  DLL копирует столько байт, сколько прислало устройство, без проверки границ.
