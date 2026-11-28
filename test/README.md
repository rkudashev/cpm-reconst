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
| `scenarios.cpp` | 14 сценариев: init, sdo_rw, sdo_processing, sdo_timeout, seg_read, pdo_fast, pdo_info, node_mgmt, pdo_config, sync_misc, events, slave_resp, eds, err_paths |
| `compare.py` | сравнение пары логов (используется и отдельно, и из run_all.py) |
| `run_all.py` | матрица: сценарии × {оригинал, реконструкция}; сравнение — в docker-образе `book-ocr` (python 3.12), т.к. локальный python 3.4 |
| `../eds/` | реальные EDS-файлы (GCAN-4056, MK523), копируются в рабочий каталог сценария `eds` |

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
py -I run_all.py            # все 14 сценариев
py -I run_all.py eds init   # подмножество
```

Итог: `==== итог: 14/14 сценариев совпадают ====`. Логи прогонов остаются в
`test_runs/<сценарий>_<orig|new>/` для разбора расхождений.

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
  последовательность конфигурации), «липкий» путь/статус (→50).

## Известные ограничения

- тайминги (Sleep/GetTickCount) не логируются — сравниваются только коды
  возврата, буферы и порядок кадров;
- не тестируются сценарии с одновременными портами (слоты 1..7) и рассинхрон
  потока при PDOCnt > 25 (задокументирован, §8 п.2).
