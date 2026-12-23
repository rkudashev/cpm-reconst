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
| `harness.h/.cpp` | IAT-хуки (CreateFileA/ReadFile/WriteFile/CloseHandle/SetCommState/GetCommState/SetCommTimeouts → виртуальный девайс; GetTickCount → виртуальные тики `TestTickSet`), мок прошивки, логи; режим `--real COM` — без хуков, работа с реальным портом. Расширения для целевых сценариев помечены `[verify]`: `sdoWriteMode` (15 вариантов ответа на SDO-запись), `failWrite[]`/`failWriteAfter[]`/`partialWrite` (инъекция ошибки записи по классу кадра), `parenDefer`+`TestFollowupNow` (отложенный ответ после `'('`), `TestFrag`/`TestFragPersist` (фрагментация входящего потока с «пустыми» чтениями) |
| `scenarios.cpp` | 53 мочных сценария: 14 базовых (init, sdo_rw, sdo_processing, sdo_timeout, seg_read, pdo_fast, pdo_info, node_mgmt, pdo_config, sync_misc, events, slave_resp, eds, err_paths) + 13 `u_*` из фирменной утилиты CPMUtility.exe (см. `../docs/utility_scenarios.md`) + 26 целевых `w_*`/`x_oob_cancel` для `SDOWriteData` и RX-потока ([docs/sdo_write_verification.md](../docs/sdo_write_verification.md)) |
| `scenarios_real.cpp` | 9 сценариев реального железа (`r_*`), отдельный реестр — доступны только в режиме `--real` |
| `compare.py` | сравнение пары логов (используется и отдельно, и из run_all.py) |
| `run_all.py` | матрица: сценарии × {оригинал, реконструкция}; сравнение — в docker-образе `book-ocr` (python 3.12), т.к. локальный python 3.4 |
| `run_edge.py` | граничные целевые сценарии `w_*`, `x_oob_cancel`: отдельный процесс на каждую DLL, печатает код возврата процесса (`0xC0000005` = access violation, `0xC0000409` = /GS cookie) и расхождения логов. Сюда вынесены случаи, где падение одной из DLL — часть проверяемого поведения |
| `../eds/` | реальные EDS-файлы (GCAN-4056, MK523), копируются в рабочий каталог сценариев с «eds» в имени (`eds`, `u_eds`) |

## Запуск

```bash
# сборка (docker, rea-mingw) — DLL и каркас.
# .def обязателен: без него mingw нумерует экспорты по алфавиту,
# а оригинал использует свои ординалы (GetVersion=@1, InitMaster=@3, ...)
cd "vc 64-bit lib"
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" rea-mingw bash -c '
  x86_64-w64-mingw32-g++ -shared -std=c++17 -DI7565CPM_API_EXPORTS -O1 -Wall -Wextra -Werror -static-libstdc++ -o I7565CPM_reconstructed/I7565CPM_rebuilt.dll I7565CPM_reconstructed/I7565CPM.cpp I7565CPM_reconstructed/platform/win/WinDll.cpp I7565CPM_reconstructed/I7565CPM.def -lwinmm -static-libgcc
  x86_64-w64-mingw32-g++ -O1 -std=c++14 -Wall -Wextra -Werror -o I7565CPM_reconstructed/test/testharness.exe I7565CPM_reconstructed/test/harness.cpp I7565CPM_reconstructed/test/scenarios.cpp I7565CPM_reconstructed/test/scenarios_real.cpp -static-libgcc -static-libstdc++'

# матрица (Git Bash; testharness.exe — Windows-PE, выполняется на хосте)
cd I7565CPM_reconstructed/test
py -I run_all.py            # все 40 сценариев
py -I run_all.py eds init   # подмножество
py -I run_all.py u_eds      # только сценарии из утилиты: перечислить по имени
py -I run_edge.py           # граничные целевые сценарии (падения процесса — часть проверки)
```

## Целевые сценарии SDOWriteData и RX-потока (`w_*`)

Добавлены сверкой реконструкции с дизассемблером оригинала
([docs/sdo_write_verification.md](../docs/sdo_write_verification.md)). Штатные
из них (13) входят в матрицу `run_all.py` и обязаны совпадать; нештатные —
в `run_edge.py`, где падение процесса — тоже результат, который сравнивается
(код возврата + логи). Один сценарий = один процесс: упав, не портит остальные.

| Сценарии | Что проверяют | Ожидание |
|---|---|---|
| `w_ok`, `w_abort`, `w_status_err`, `w_long`, `w_flow_paren`, `w_writefail`, `w_cancelfail`, `w_tdlen` | штатные ветки: pre-check, `'('` в обоих циклах, ошибки записи и отмены, TDLen 0…503, abort/статусы, узлы 0…255 | совпадают (матрица) |
| `w_frag_ctrl`, `w_frag7`, `w_frag1x3`, `w_frag1x10`, `w_fragseg` | RX-поток: кадр из нескольких «пустых» чтений и порций; `rdFail` сбрасывается при успешном чтении (Н-1) | совпадают (матрица) |
| `w_stzero`, `w_short3` | статус 0 при `rlen` < 4, мелкий стек — падают **обе** DLL (`0xC0000005`) | совпадают |
| `w_stzero_deep`, `w_short3…6_deep` | то же с ≥ 330 КБ занятого стека: оригинал усекает длину копии до 16 бит (Н-2: возвращает 0, `RDLen` = 65532…65535), реконструкция копирует 32-битную длину ≈ 4 ГиБ | `0` vs `0xC0000005` — **расхождение Н-2, не исправлено** |
| `w_tdlen504` … `w_tdlen65540` | `TDLen` > 503: у оригинала перелив `tx[512]` бьёт по cookie /GS (`0xC0000409`). Реконструкция теперь тоже пишет на стек, но mingw без /GS: 504/600 — переживает, 65540 — усекает `TDLen` до 16 бит и отправляет короткий кадр, 1000/65535 — падает `0xC0000005` | расхождение границ падения (Н-3; коды `0xC0000409` у mingw не воспроизводимы) |
| `w_long` | ответ на запись с 97/252 байтами данных. **Регрессия**: после сужения `rdata` до 20 Б реконструкция падает `0xC0000005` (перелив из `checkResponse` в кадре mingw), оригинал возвращает 0 — его перелив уходит в мёртвый `tx[512]`. В матрице `w_long` красный до возврата буферу достаточного размера | **расхождение Н-4 после правки** |
| `x_oob_cancel` | отмена для класса без кадра отмены (`0x3A`) с `Cobid > 0x7FF` выводит `ReqTable::pdo` за границу таблицы (Н-5); последствия записи за таблицей зависят от раскладки данных сборки | в текущей сборке на `0x1000` падают обе DLL, трафик разный |

Стабильность: frag- и paren-сценарии детерминированы (пустые чтения считаются
харнессом, а не временем); `w_frag1x3`/`w_fragseg`/`w_flow_paren` проверены
10 повторами без расхождений.

### Вариант через CMake (образ `cpm-dev`)

Альтернатива docker-one-liner'у: самодокументированный образ с mingw-w64 (GCC 12,
posix-threads), cmake+ninja, clang-format/clang-tidy/cppcheck, gcovr/lcov, valgrind
(для linux-сборок ядра), gdb-multiarch. Wine НЕ используется: тесты гоняются на хосте.

```bash
cd "vc 64-bit lib"
sh re_scripts/build_cmake.sh                      # образ соберётся при первом запуске
# вручную: cmake -S I7565CPM_reconstructed -B I7565CPM_reconstructed/build/win64 -G Ninja #          -DCMAKE_TOOLCHAIN_FILE=re_scripts/mingw.toolchain.cmake -DCMAKE_BUILD_TYPE=
#          cmake --build I7565CPM_reconstructed/build/win64 -j
```
Артефакты те же: `I7565CPM_rebuilt.dll` и `test/testharness.exe` (матрица 27/27 проверена; с целевыми
сценариями — 40, см. раздел «Целевые сценарии» выше).
Внимание: сборка в `build/cov` (покрытие) перезаписывает те же артефакты — после неё
пересоберите `build/win64` (`cmake --build build/win64 --clean-first`). Каталоги
сборки — внутри проекта (`I7565CPM_reconstructed/build/<пресет>`), в .gitignore.

### Покрытие без wine (gcov через GCOV_PREFIX)

```bash
# 1) сборка с инструментацией (в контейнере)
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" -w /w cpm-dev bash -c '
  cmake -S I7565CPM_reconstructed -B I7565CPM_reconstructed/build/cov -G Ninja         -DCMAKE_TOOLCHAIN_FILE=/w/re_scripts/mingw.toolchain.cmake -DCMAKE_BUILD_TYPE=         -DCMAKE_CXX_FLAGS=--coverage -DCMAKE_EXE_LINKER_FLAGS=--coverage         -DCMAKE_SHARED_LINKER_FLAGS=--coverage && cmake --build I7565CPM_reconstructed/build/cov -j'
# 2) прогон на хосте — .gcda уезжают в re_work/covdata (GCOV_PREFIX_STRIP=1 срезает "/w")
export GCOV_PREFIX="$(pwd -W)/re_work/covdata" GCOV_PREFIX_STRIP=1
for s in init sdo_rw seg_read; do mkdir -p re_work/covrun/$s && (cd re_work/covrun/$s &&   ../../../I7565CPM_reconstructed/test/testharness.exe   ../../../I7565CPM_reconstructed/I7565CPM_rebuilt.dll $s log >/dev/null); done
# 3) отчёт (в контейнере): сложить .gcda на место и позвать gcovr
#    cp -r re_work/covdata/I7565CPM_reconstructed/build/cov/. I7565CPM_reconstructed/build/cov/
#    gcovr -r . --object-directory I7565CPM_reconstructed/build/cov --gcov-executable x86_64-w64-mingw32-gcov #          --filter I7565CPM_reconstructed --txt re_work/coverage/coverage.txt #          --html re_work/coverage/coverage.html
```

### Статанализ (профиль C++) и стиль

Ядро — cppcheck 2.17, собранный прямо в cpm-dev (Debian заморожен на 2.10, там
нет `--report-type`; тот же рецепт, что в Dockerfile.cppcheck). `--report-type`
проверок не добавляет: он подписывает находки ядра номерами правил и
классификацией (Required/Advisory) по встроенной таблице соответствия.
C++-стандарты на выбор через кэш-переменную `CPPCHECK_REPORT_TYPE`:
`autosar` (по умолчанию), `misra-cpp-2023`, `misra-cpp-2008`, `cert-cpp-2016`.
Отдельных чекеров AUTOSAR/MISRA C++ нет ни в open-source cppcheck, ни в
clang-tidy (`--autosar`/`--premium=...` — платный Cppcheck Premium); аддон
misra.py (MISRA C:2012 — правила для C) сознательно не используется. Настоящий
MISRA C++-профиль — это PVS-Studio/Coverity/Axivion.

Команда — target `cppcheck` в CMakeLists (через обёртку):

```bash
sh re_scripts/build_cmake.sh cppcheck       # == cmake --build I7565CPM_reconstructed/build/win64 --target cppcheck
# другой стандарт: переконфигурировать с -DCPPCHECK_REPORT_TYPE=misra-cpp-2023
# (пример в шапке re_scripts/build_cmake.sh) и повторить; либо автономно:
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" -w /w cpm-dev   cppcheck --report-type=autosar --enable=warning,style,performance,portability --cppcheck-build-dir=/tmp/bdd --std=c++17 --platform=win64            --inline-suppr --quiet -I I7565CPM_reconstructed I7565CPM_reconstructed
```

Текущее состояние (2.17.1): 199 находок, из них 155 подписаны AUTOSAR C++14:
152× A5-2-2 (C-style приведения), 2× A12-1-1 (неинициализированные члены
acc/param), 1× A12-1-4 (non-explicit ctor WaitMode); в раскраске misra-cpp-2023
подписываются 8 (15.1.3, 15.1.4, 11.6.2 и 0.0.2 — находка без прямого
эквивалента). Свежие отчёты: re_work/cppcheck_autosar_report.txt,
re_work/cppcheck_misracpp2023_report.txt.

Стиль — clang-format (.clang-format):

```bash
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" -w /w cpm-dev   clang-format --dry-run -Werror I7565CPM_reconstructed/Protocol.hpp
```

Итог (матрица 40 сценариев): **39/40** — красный `w_long`, сторож регрессии Н-4
из `docs/sdo_write_verification.md` (перелив из `rdata[20]` в кадре mingw;
до сужения буфера сценарий совпадал). Логи прогонов остаются в
`test_runs/<сценарий>_<orig|new>/` для разбора расхождений, прогоны
`run_edge.py` — в `edge_runs/`. Полная матрица идёт ~2 мин (в `u_scan`,
`u_addnode`, `u_connect`, `w_flow_paren`, `w_writefail`, `w_cancelfail` есть
намеренные ожидания таймаутов).

## Реальное железо (run_real.py + scenarios_real.cpp)

Те же дифференциальные прогоны, но против настоящей шины: сценарии `r_*`
живут в отдельном файле `scenarios_real.cpp` (свой реестр, в мочном режиме
недоступны), каркас запускается с флагом `--real COM` и **не** подменяет
COM-порт — DLL работают с реальным адаптером I-7565-CPM и узлом.

```bash
# батарея с автоопределением: r_probe ищет скорость (от 1 Мбит вниз) и node-id
py -I run_real.py 3
# скорость/узел известны — probe пропускается (предпочтительно, см. bus-off ниже)
py -I run_real.py 3 --baud 7 --node 1
# одиночный сценарий (r_diag — сырой CAN-статус адаптера, не для сравнения)
py -I run_real.py 3 --baud 7 --node 1 r_sdo
```

- сравнивается `api.log` (коды возврата + буферы); `dev.log` в реальном
  режиме пуст — кадров шины каркас не видит (сниффера нет);
- каждый меняющий узел сценарий делает stash/restore словаря: читает объекты
  и пишет назад ровно те байты, что устройство реально отдало (короткое
  чтение или отказ не превращаются в запись мусора), поэтому прогон каждой
  DLL стартует в одинаковом состоянии узла;
- `r_nmt` — живая работа с NMT: `AddNode(mode=2)` → `NMTGetState` (127,
  Pre-operational после boot-up) → `Operational` (5) → `Pre-operational`
  (127) → `Reset Node` (129) → 127 → `Reset Communication` (130) → 127;
  адаптер принимает NMT только к узлам из своего списка, поэтому отвергнутый
  путь (NMT без AddNode → 9) покрыт в `r_pdo`/`r_sdo`;
- `r_eds` (конфигурация по реальному EDS) идёт последним: stash снимается
  после конфигурации и restore возвращает узел в то же состояние. Словарь
  GCAN живёт в ОЗУ — заводские значения возвращаются перезапуском питания
  узла (команду сохранения 0x1010 батарея не подаёт);
- итог на стенде I-7565-CPM (COM3) + GCAN-4056 (1 Мбит, node 1): **7/7**.

Нюансы, выявленные железом и учтённые в каркасе:

- после `ShutdownMaster` адаптеру/FTDI нужно время: мгновенный re-open
  проходит, но рукопожатие `$00M` остаётся без ответа (оригинал при этом
  «возвращает» случайный остаток AX). Между закрытием и следующим
  `InitMaster` — пауза и до 5 попыток; число попыток в лог не пишется;
- скан выполняет сам адаптер и занимает больше 300 мс — таймауты сценариев
  3000 мс;
- прошивки узлов без авто-выхода из bus-off (GCAN-4056) глохнут от кадров
  неверных скоростей и оживают только после перезапуска питания: `r_probe`
  идёт от 1 Мбит вниз, а при известных скорости/узле — сразу `--baud/--node`;
- адаптер отвечает статусом 9 (NodeErr) на операции с узлом, не добавленным
  через `AddNode`, и 27 (COBIDErr) — на PDO-операции с неустановленным
  COB-ID; эти статусы и поймали расхождения из следующего абзаца.

Найдено на железе и исправлено в реконструкции (мок это не ловил — его
статусы всегда 0):

1. `InitGlobals` должен заполнять `g_nodeId` значением 0xFF, а не 0: после
   несостоявшего `InitMaster` реконструкция считала мастер инициализированным
   (`CheckMaster` проходил) и `ScanNode`/`ShutdownMaster` уходили в порт
   вместо отказа 7;
2. двенадцать экспортов не возвращали байт статуса устройства при доставке
   кадра-статуса, возвращая 0: `SDOWriteData`, `NMTGetState`, `GetRxPDOID`,
   `GetTxPDOID`, `PDORemote`, `ReadLastEMCY`, `GetMasterMode`,
   `GetFirmwareVersion`, `GetSYNCID`, `GetEMCYID`, `GetCyclicSYNCInfo`,
   `GetMultiPDOData`; `PDORemote` вдобавок не записывал `*DLen` (оригинал
   кладёт туда длину доставки даже для кадра-статуса — в логе 0).

Итоговые прогоны: мок **27/27** + железо **7/7** (железо — до второй волны
правок; после неё мок снова 27/27).

Вторая волна найдена сверкой с дизассемблером оригинала и расширенными
пробами (без железа); после неё с оригиналом совпадают и 27 сценариев, и
матрица 47 ожидающих экспортов × 13 режимов устройства, и 12 расширенных
проб:

- `InitMaster`: неудача рукопожатия → **3** (не 14); non-block после
  отправки → **41**; повторный block-вызов дожидается висящий запрос без
  новых кадров и без пересоздания RX-потока (раньше пересылались
  handshake+init, а создаваемый поток `ShutdownMaster` убивал на старте —
  процесс мог зависнуть при выходе);
- `SDOWriteData`: pre-check висящего запроса (доставка → разбор, `'('` →
  отмена), non-block → **41** после отправки и **40** после отмены,
  SDO abort → **25**;
- `ResponseMasterSDO/PDO` возвращают байт статуса подтверждения (таймаут —
  35); в `InitGlobals` статус записей событий = 0xFF, как в оригинале
  (из-за нуля `MasterSendBootupMsg` после ошибки записи возвращал 0 вместо
  35);
- байт статуса устройства возвращают также `GetCANStatus`,
  `RemoveNode`/`RemoveAndResetNode`, `GetRxPDOID`/`GetTxPDOID` (при статусе
  `*PDO_Cnt` = 0), `GetCyclicSYNCInfo` (выходы заполняются нулями);
  `ReadLastEMCY` без EMCY (0xFF) → **15** при любом статусе;
- `PDOWrite_Fast`/`PDORemote_Fast` пробрасывают ошибку записи (39/38);
  `ShutdownMaster` при короткой записи → **38** (не 39);
- `SDOReadFile`: имя `.seg`-файла строится от **слота** (не порта), чтение
  в полёте → **40** (не 41), `Start` за концом файла → **22** (не 15);
- `InstallReadSDO/WriteSDO/RxPDO/RemotePDOISR`: занятый слот ISR → **0** до
  проверки node=0 (порядок проверок оригинала);
- EDS: значения `$NODEID`, которые не разбираются (`$` не перед `NODEID`,
  `$NODEID` без `+`) → стоп конфигурации с `0x33` (раньше уходил мусорный
  COB-ID); поддержана форма `0x80+$NODEID`; список PDO обрывается на первой
  секции без `sub1`; `wcstombs_s` без проверки результата;
- `WaitResponse`: после успешной отмены `'('` в non-block — `Sleep(1)` и 40.

Ещё одна расхождение найдено сверкой с дизассемблером (ветка `decomp_rework`):
`checkResponse` для записей PDO-классов при `'('` и закрытом окне таймаута.
Оригинал (asm `0x180001311..0x180001323`) берёт второе значение
`GetTickCount()` и проверяет `0xFFFFFFFF - now <= timeout` — счётчик в
последних `timeout` мс перед переполнением; тогда он возвращает 41 и **не
сбрасывает** `'('`. Реконструкция писала `(timeout - now) <= timeout` и
сбрасывала статус до проверки. На реальных тиках ветка не выполнялась ни в
одном сценарии, поэтому в `sdo_timeout` добавлен блок «поздняя `'('`» с
подменой `GetTickCount` (`TestTickSet`): там старая реконструкция даёт
`41, 35, 41, 35` вместо `41, 40, 40, 35` оригинала ([protocol.md §8
п.15](../docs/protocol.md)).

## Покрытие

- рукопожатие, слоты, повторный `InitMaster`, ошибки до/после инициализации;
- SDO: экспедиционные чтения (4/1 Б), abort (→ `CPM_Abort`), запись (с
  MarkPending), abort-transmit; статус `'('` + cancel + досыл; non-block (→41);
  таймауты; сегментированный приём и квирк имени `.seg`-файла (→15);
- поздняя `'('` — кадр-статус после закрытия окна таймаута записи (non-block
  `GetMultiPDOData`): на обычных тиках → 35 без отмены; у переполнения
  `GetTickCount` (тики задаются хуком `TestTickSet`) → отмена и 40, 40,
  затем 35 (`sdo_timeout`);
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
- **целевые сценарии `SDOWriteData` и RX-потока** (`w_*`): все ветки
  pre-check и блок-цикла (`'('` + отмена, в т.ч. неуспешная), non-block
  (41/40), abort/статусы/чужой узел, `TDLen` 0…65540, узлы 0…255, ответы
  `rlen` = 0…3 и 97/252 байта, ошибки записи/отмены; фрагментация входящего
  кадра с «пустыми» чтениями (сброс `rdFail` при успешном чтении, Н-1) и
  сегментное чтение 3000 Б по 64 Б; границы стека — `rlen` < 4 с мелкого и
  глубокого стека, `TDLen` > 503 (см. таблицу ожиданий в разделе
  «Целевые сценарии» выше).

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
  тики `GetTickCount` подменяются только в блоке «поздняя `'('`» сценария
  `sdo_timeout`;
- не тестируются сценарии с одновременными портами (слоты 1..7 — мок один на
  все порты) и рассинхрон потока при PDOCnt > 25 (задокументирован, §8 п.2);
- многопоточность покрыта одним детерминированным пересечением
  (`u_pm_thread`), а не произвольными наложениями вызовов;
- ответы мока не выходят за размеры буферов утилиты (`byte[8]`, `byte[50]`):
  DLL копирует столько байт, сколько прислало устройство, без проверки границ.
