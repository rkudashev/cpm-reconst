# Сборка и тестирование I7565CPM_reconstructed вручную

Описывает, как собрать реконструкцию и прогнать тесты руками — только то, что
уже есть в проекте. Основа: `CMakeLists.txt`, `CMakePresets.json`,
`../re_scripts/build_cmake.sh`, `test/*.py`, `test/README.md`.

## 1. Что собирается

| Цель | Результат | Куда кладётся |
|---|---|---|
| `I7565CPM_rebuilt` (DLL) | `I7565CPM_rebuilt.dll` — экспорты по ординалам 1..78 из `I7565CPM.def` | корень проекта (`I7565CPM_reconstructed/`) |
| `testharness` (exe) | `testharness.exe` — дифференциальный каркас | `test/` |
| `cppcheck` | статанализ ядра (профиль C++) | вывод в консоль |

- Ядро (`I7565CPM.cpp`, `Protocol*`, `ReqTable*`, `EventHub*`, `Eds*`, `Thread*`)
  платформенно-нейтральное; транспорт и точка входа — `platform/win/*.cpp` или
  `platform/linux/*.cpp`.
- Библиотека: C++17, `-O1 -Wall -Wextra -Werror`, `-static`. Харнесс: C++14,
  только для Windows x64 (весь на `windows.h`).
- Флаги конфигурации сборки нет: `CMAKE_BUILD_TYPE` пустой, оптимизацию задаёт
  сам `CMakeLists.txt`.

Пресеты (`CMakePresets.json`):

| Пресет | Что даёт | Каталог сборки |
|---|---|---|
| `win64` | DLL + `testharness.exe` | `build/win64` |
| `win32` | только DLL | `build/win32` |
| `linux64` | `libI7565CPM_rebuilt.so` | `build/linux64` |
| `linux32` | `.so` x86 (`-m32`, нужен multilib) | `build/linux32` |

Каталоги сборки лежат внутри проекта (`I7565CPM_reconstructed/build/`) и
исключены из git (`.gitignore`). Харнесс собирается **только** в `win64` —
тесты существуют лишь для него.

## 2. Требования

| Компонент | Зачем | Где взять |
|---|---|---|
| Docker Desktop (запущенный) | сборка в образе `cpm-dev` | хост |
| образ `cpm-dev` | mingw-w64 GCC 12 (posix) x64/i686, cmake, ninja, cppcheck 2.17, clang-format, valgrind, gcovr | `../re_scripts/Dockerfile.cpm-dev` |
| Python | скрипты `test/*.py` | хост (на машине стоит 3.4 — скрипты под него и написаны, запускать через `py -I`) |
| оригинал `I7565CPM.dll` | эталон дифференциальных тестов | `../I7565CPM.dll` (корень «vc 64-bit lib») |
| адаптер I-7565-CPM + CANopen-узел | только для `run_real.py` | стенд |

Docker нужен **только** для сборки, cppcheck и clang-format. Сами тесты
(`run_all.py`, `run_edge.py`, `run_real.py`) выполняются на Windows-хосте и
сравнение логов делают локальным `compare.py` — Docker им не требуется
(`compare_logs` с образом `book-ocr` в `run_all.py` есть, но из `main()` не
вызывается).

## 3. Сборка

Все команды — из корня `vc 64-bit lib` (каталог, где лежит `I7565CPM.dll`),
из Git Bash.

### 3.1. Обёртка (основной путь)

```bash
sh re_scripts/build_cmake.sh              # win64: DLL + testharness.exe
sh re_scripts/build_cmake.sh win64        # то же явно
sh re_scripts/build_cmake.sh win32        # только x86-DLL в build/win32
sh re_scripts/build_cmake.sh linux64      # .so в build/linux64
sh re_scripts/build_cmake.sh linux32      # .so x86 в build/linux32
sh re_scripts/build_cmake.sh win64 cppcheck   # статанализ
```

Скрипт сам собирает образ `cpm-dev` при первом запуске (долго: cppcheck
строится из исходников), затем внутри контейнера выполняет
`cmake --preset <платформа>` и `cmake --build <каталог> -j`.

Проверка результата: свежие `I7565CPM_reconstructed/I7565CPM_rebuilt.dll` и
`I7565CPM_reconstructed/test/testharness.exe` (сравните время изменения с
исходниками).

### 3.2. Вручную, без обёртки

```bash
cd "vc 64-bit lib"
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" -w /w cpm-dev bash -c '
  cmake -S I7565CPM_reconstructed --preset win64 &&
  cmake --build I7565CPM_reconstructed/build/win64 -j'
```

Эквивалент без пресета:

```bash
cmake -S I7565CPM_reconstructed -B I7565CPM_reconstructed/build/win64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=/w/re_scripts/mingw.toolchain.cmake -DCMAKE_BUILD_TYPE=
cmake --build I7565CPM_reconstructed/build/win64 -j
```

Номера пресетов можно узнать так: `cmake --list-presets` из
`I7565CPM_reconstructed` (работает и на хосте — Docker для этого не нужен).

### 3.3. Одной командой g++ (без CMake)

Рецепт из `test/README.md`:

```bash
cd "vc 64-bit lib"
docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" rea-mingw bash -c '
  x86_64-w64-mingw32-g++ -shared -std=c++17 -DI7565CPM_API_EXPORTS -O1 -Wall -Wextra -Werror \
    -static-libstdc++ -o I7565CPM_reconstructed/I7565CPM_rebuilt.dll \
    I7565CPM_reconstructed/I7565CPM.cpp I7565CPM_reconstructed/platform/win/WinDll.cpp \
    I7565CPM_reconstructed/I7565CPM.def -lwinmm -static-libgcc
  x86_64-w64-mingw32-g++ -O1 -std=c++14 -Wall -Wextra -Werror \
    -o I7565CPM_reconstructed/test/testharness.exe \
    I7565CPM_reconstructed/test/harness.cpp I7565CPM_reconstructed/test/scenarios.cpp \
    I7565CPM_reconstructed/test/scenarios_real.cpp -static-libgcc -static-libstdc++'
```

**Внимание:** этот рецепт устарел относительно `CMakeLists.txt` — он
компилирует только `I7565CPM.cpp` и `WinDll.cpp`, а ядро с 9 декабря разбито на
отдельные файлы (`Protocol.cpp`, `ReqTable.cpp`, `EventHub.cpp`, `Eds.cpp`,
`Thread.cpp`, `platform/win/ComPort.cpp`, `platform/win/Sys.cpp`). В таком виде
он, судя по составу источников, не слинкуется (не проверял); рабочий путь —
через CMake.

### 3.4. Нативная сборка на хосте (MSYS2) — не работает

На хосте стоят `cmake 4.0.0-rc1`, `ninja`, MSYS2 ucrt64 GCC 14.2, `cppcheck
2.17.1`. Попытка нативной конфигурации пресета `win64` на хосте (22.12, старый
каталог `../build-mingw`) **не прошла**: проверка компилятора падает с `collect2:
ld returned 1 exit status`, `build.ninja` не создан. Причины в файлах проекта не
разобраны (вероятно, тулчейн-файл рассчитан на linux-хостовый mingw: имена
`x86_64-w64-mingw32-g++` без `.exe`, ucrt вместо msvcrt у GCC 12 в образе).
Пока пользуйтесь Docker-путём. Если всё же пробовать нативно — исключите
`build/win64` перед новой попыткой, чтобы не подхватить кэш от неудачной
конфигурации.

### 3.4.1. Диагностика сборки

- `-Werror` включён и для DLL, и для харнесса — любое предупреждение ломает
  сборку. Читайте первую ошибку в выводе, а не последнюю.
- Конфигурация обрывается с `cppcheck не найден` — в `PATH` контейнера нет
  `cppcheck` (в `cpm-dev` он есть, в `rea-mingw` — нет). Это проверка на этапе
  **конфигурации**, она нужна даже если вы собираете только DLL.
- После сборки с покрытием (`build/cov`, см. `test/README.md`) артефакты нужно
  пересобрать: `cmake --build build/win64 --clean-first`.

### 3.5. Стиль

Проверка `clang-format` (в `cpm-dev`, файла `.clang-format` в корне проекта):

```bash
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W 2>/dev/null || pwd):/w" -w /w cpm-dev \
  clang-format --dry-run -Werror I7565CPM_reconstructed/Protocol.hpp
```

На хосте `clang-format` в `PATH` нет.

## 4. Тесты

Тесты дифференциальные: каждый сценарий прогоняется на **обеих** DLL
(оригинал `../I7565CPM.dll` и `I7565CPM_rebuilt.dll`), после чего сравниваются
логи в `test/test_runs/<сценарий>_<orig|new>/`:

- `log.api.log` — коды возврата и выходные буферы каждого вызова API;
- `log.dev.log` — все кадры шины в обе стороны.

Совпадение обоих логов = одинаковое поведение. Keep-alive `> 3a 01 40` и строка
`== dll:` при сравнении отбрасываются.

Запуск — из `I7565CPM_reconstructed/test`, из Git Bash, через `py -I`.

### 4.1. Матрица `run_all.py` — 40 штатных сценариев

```bash
cd I7565CPM_reconstructed/test
py -I run_all.py                 # все 40
py -I run_all.py eds init        # подмножество по имени
py -I run_all.py w_ok w_abort    # только целевые w_*
```

Состав (40): 14 базовых, 13 `u_*` (сценарии фирменной утилиты CPMUtility.exe),
13 `w_*` (целевые `SDOWriteData`/RX-поток). Полный список — `SCENARIOS` в
`test/run_all.py`.

Что делает скрипт: для каждого сценария пересоздаёт рабочий каталог
`test_runs/<сценарий>_<orig|new>` (для сценариев с «eds» в имени копирует туда
файлы из `eds/`), запускает `testharness.exe <dll> <сценарий> log`, ждёт до
180 с, сравнивает `api` и `dev` через `compare.py`. Итог печатается строкой
`==== итог: N/40 сценариев совпадают ====` и списком расхождений; код возврата
`0` — всё совпало, `1` — есть расхождения, `2` — не найдена DLL или харнесс.
Полная матрица идёт около 2 минут.

Ожидание по `test/README.md`: **39/40**, красный `w_long` (регрессия Н-4).

### 4.2. Граничные сценарии `run_edge.py` — 26 нештатных

Сценарии, где падение процесса — часть проверяемого поведения. Отдельный
процесс на каждую DLL, таймаут 60 с, печатаются код возврата процесса
(`0xC0000005` — access violation, `0xC0000409` — /GS) и первые расхождения
логов (до 6 на лог). Логи — в `test/edge_runs/<сценарий>_<orig|new>/`.

```bash
py -I run_edge.py                     # все 26
py -I run_edge.py w_stzero x_oob_cancel
```

**Скрипт всегда возвращает 0** — итог читайте в последней строке
`==== N/26 совпадают (rc и логи); расхождения: ...`. Часть расхождений там
известные и ожидаемые:

| Сценарии | Ожидание |
|---|---|
| `w_ok`, `w_abort`, `w_status_err`, `w_stzero`, `w_short3`, `w_cancelfail`, `w_frag_*` (5), `w_flow_paren`, `w_writefail`, `w_tdlen` | SAME |
| `w_long` | DIFF (Н-4, тот же, что красный в матрице) |
| `w_stzero_deep`, `w_short3_deep` … `w_short6_deep` | DIFF — Н-2: оригинал `0`, реконструкция `0xC0000005` |
| `w_tdlen504`, `w_tdlen600`, `w_tdlen1000`, `w_tdlen65535`, `w_tdlen65540` | DIFF — Н-3: границы падения зависят от сборки (`0xC0000409` mingw не воспроизводит) |
| `x_oob_cancel` | DIFF — Н-5 |

Отсюда ориентир: 12 SAME / 14 DIFF. Новым регрессом считается расхождение
вне этой таблицы или смена ожидаемого кода возврата у перечисленных.

### 4.3. Реальное железо `run_real.py` — 9 `r_*`

Работа без мока с настоящим адаптером и узлом. Сравнивается только `api.log`
(`dev.log` пуст — каркас шину не видит). Батарея — 7 сценариев: `r_info`,
`r_scan`, `r_sdo`, `r_nmt`, `r_events`, `r_pdo`, `r_eds`.

```bash
py -I run_real.py 3                      # автоопределение скорости и node-id (r_probe)
py -I run_real.py 3 --baud 7 --node 1    # скорость/узел известны — предпочтительно
py -I run_real.py 3 --baud 7 --node 1 r_sdo    # одиночный сценарий
```

Формат аргументов: `<COM> [--baud B] [--node N] [сценарий ...]`. Таймаут на
прогон 240 с. Ожидание на стенде I-7565-CPM (COM3) + GCAN-4056 (1 Мбит, node
1): **7/7**.

- Предпочитайте `--baud/--node`: `r_probe` перебирает скорости с 1 Мбит вниз,
  а узлы без авто-выхода из bus-off (GCAN-4056) от неверной скорости глохнут до
  перезапуска питания.
- Сценарии пишут в узел только прочитанное (stash/restore), команду сохранения
  0x1010 не подают. Если узел всё же ушёл в странное состояние — снимите и
  подайте питание.
- `r_diag` (сырой CAN-статус адаптера) и `r_probe` — служебные, не для
  сравнения.

### 4.4. Один сценарий вручную

Прямой вызов каркаса:

```
testharness.exe <dll> <сценарий> <префикс_логов> [--real COM [--baud B] [--node N]]
```

Запускать из **пустого рабочего каталога** — каркас пишет туда `.seg`-файлы и
читает EDS по относительным путям (для `eds`/`u_eds` скопируйте туда файлы из
`eds/`):

```bash
cd "vc 64-bit lib"
mkdir -p re_work/manual/eds_orig && cp I7565CPM_reconstructed/eds/* re_work/manual/eds_orig/
cd re_work/manual/eds_orig
../../../I7565CPM_reconstructed/test/testharness.exe ../../../I7565CPM.dll eds log
ls                      # log.api.log, log.dev.log
```

Имена сценариев: базовые (`init`, `sdo_rw`, `sdo_processing`, `sdo_timeout`,
`seg_read`, `pdo_fast`, `pdo_info`, `node_mgmt`, `pdo_config`, `sync_misc`,
`events`, `slave_resp`, `eds`, `err_paths`), `u_*` (13), `w_*` (25) +
`x_oob_cancel`, `r_*` (только с `--real`). Регистр — в `test/scenarios.cpp` и
`test/scenarios_real.cpp`.

Сравнение двух любых прогонов:

```bash
py -I I7565CPM_reconstructed/test/compare.py <путь>/log.api.log <путь>/log.api.log
```

### 4.5. Демо на C# (`csharp/`)

Мини-демо `CpmDemo.exe` (P/Invoke к `I7565CPM_rebuilt.dll`), нужен только .NET
Framework 4 (`csc` входит в Windows):

```bat
cd I7565CPM_reconstructed\csharp
build.cmd                          :: собирает CpmDemo.exe в этой папке
CpmDemo.exe                        :: без адаптера: CreateContext, InitMaster(COM99) -> 2, Shutdown
CpmDemo.exe --dll <папка>          :: взять DLL из другой папки
CpmDemo.exe 3 1                    :: реальный адаптер: COM3, node 1
```

Без аргументов демо выполняется без железа и печатает коды возврата — это
не сравнение с оригиналом, а дымовая проверка загрузки DLL и вызовов.

## 5. Статанализ и покрытие

cppcheck (стандарт подписи находок — кэш-переменная `CPPCHECK_REPORT_TYPE`:
`autosar` по умолчанию, `misra-cpp-2023`, `misra-cpp-2008`, `cert-cpp-2016`,
`normal`):

```bash
sh re_scripts/build_cmake.sh win64 cppcheck
# другой стандарт: переконфигурировать и повторить
MSYS_NO_PATHCONV=1 docker run --rm -v "$(pwd -W):/w" -w /w cpm-dev bash -c '
  cmake -S I7565CPM_reconstructed -B I7565CPM_reconstructed/build/win64 -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE=/w/re_scripts/mingw.toolchain.cmake \
    -DCMAKE_BUILD_TYPE= -DCPPCHECK_REPORT_TYPE=misra-cpp-2023 &&
  cmake --build I7565CPM_reconstructed/build/win64 --target cppcheck'
```

Анализируется платформа текущей сборки (чужая `platform/*` и каталог `build/`
исключаются).
Последнее известное состояние (cppcheck 2.17.1, `autosar`): 199 находок, 155
подписаны AUTOSAR C++14 (152× A5-2-2, 2× A12-1-1, 1× A12-1-4). Отчёты —
`../re_work/cppcheck_autosar_report.txt`, `../re_work/cppcheck_misracpp2023_report.txt`.

Покрытие (gcov через `GCOV_PREFIX`, без wine) и valgrind для linux-сборок —
рецепты в `test/README.md` (разделы «Покрытие без wine» и про образ `cpm-dev`).

## 6. Чек-лист быстрой проверки

```bash
cd "vc 64-bit lib"                                   # каталог с I7565CPM.dll
sh re_scripts/build_cmake.sh                         # DLL + харнесс
cd I7565CPM_reconstructed/test
py -I run_all.py                                     # ожидание 39/40, красный w_long
py -I run_edge.py                                    # ожидание 12/26 SAME, остальное — известные Н-2..Н-5
# с железом:
py -I run_real.py 3 --baud 7 --node 1                # ожидание 7/7
```

## 7. На что обратить внимание (состояние на момент написания)

- **Docker не запущен** — `docker info` не отвечает, так что сборка и cppcheck
  сейчас невозможны до запуска Docker Desktop.
- **Артефакты старее исходников.** `I7565CPM_rebuilt.dll` и `testharness.exe`
  собраны 11.12, а `I7565CPM.cpp` (22.12), `ReqTable.cpp/.hpp` (22.12) менялись
  позже. До пересборки тесты проверяют прошлую версию библиотеки.
- **Незакоммиченные изменения** в git: `I7565CPM.cpp`, `ReqTable.*`,
  `test/harness.cpp` и пять новых `docs/*_verification.md`.
- **Старый `../build-mingw`** остался лежать с неудачной нативной конфигурацией
  (см. §3.4); пресеты его больше не используют, каталог можно удалить.
- **Расхождение в счётчиках `test/README.md`**: там фигурируют и 27, и 40, и
  «53 сценария»; актуальные числа — матрица 40, edge 26, real 7 (+`r_probe`,
  `r_diag`). Ориентируйтесь на списки в самих скриптах.
- **Коды падений зависят от тулчейна**: `-static`, mingw без /GS. Собранные
  другим компилятором (например, MSVC или MSYS2 ucrt GCC 14) DLL в `run_edge.py`
  могут дать другие коды возврата у `w_tdlen*` и `w_short*`.
- **`*.exe` и `*.dll` в `.gitignore`** — артефакты в репозитории не хранятся,
  после чистого клона нужна пересборка.
- **Список сценариев — у самого каркаса**: запуск `testharness.exe` без
  аргументов печатает usage и все имена (`mock scenarios:` и `real scenarios:`)
  и возвращает 2. Неизвестное имя → `unknown scenario: <имя>`, тоже код 2
  (`unknown real scenario` в режиме `--real`).
- **Пути к DLL** в `testharness.exe` — относительные к рабочему каталогу; DLL
  грузится через `LoadLibraryExA(..., LOAD_WITH_ALTERED_SEARCH_PATH)`, так что
  рядом с проверяемой DLL не должно лежать чужих библиотек с теми же именами.

```
