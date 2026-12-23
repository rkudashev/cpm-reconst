# Проверка точности реконструкции `I7565CPM_SDOReadFile`

| | |
|---|---|
| Дата | 2026-12-12 |
| Объект | `I7565CPM.cpp`: `I7565CPM_SDOReadFile` (строки 1337–1375), ветка `decomp_rework`, HEAD `3715001` плюс незакоммиченный `test/harness.cpp` |
| Эталон | `I7565CPM.dll` 2.0.4.0 x64 (sha256 `403dcf16…bc501`), ординал 19 @ `0x180001710`, 453 байта (`0x180001710–0x1800018d5`) |
| Инструменты | `objdump` 2.40, `cmake`/`ninja`/mingw-w64 GCC 12, `gcov` 12 из образа `cpm-dev`; прогоны — на хосте Windows |

Исходники не редактировались: сборка и все прогоны выполнены во временной копии проекта (см. Приложение Б).

## Итог

Логика функции реконструирована точно: порядок проверок, коды возврата, формат имени файла, усечение `Len` по концу файла и чтение обычного файла совпадают с оригиналом. Расхождения найдены только в файловой части. Оригинал читает файл через MFC `CFile`, то есть напрямую через Win32 API (`CreateFileA`, `GetFileSize`, `SetFilePointer`, `ReadFile`), а реконструкция — через `FILE*` (`fopen`/`fseek`/`ftell`/`fread`). Из этой замены следуют три расхождения в самой функции и одно в писателе `.seg`, построенном так же.

| № | Где | Что | Серьёзность |
|---|---|---|---|
| Ф-1 | `I7565CPM.cpp:1358` | Файл открывается с общим доступом (`fopen(name, "rb")`), в оригинале — монопольно. Если файл уже открыт другим handle, оригинал возвращает 15, реконструкция читает данные и возвращает 0 | низкая |
| Ф-2 | `I7565CPM.cpp:1372` | Ошибка чтения: оригинал бросает исключение из экспорта, и процесс завершается (`0xE06D7363`); реконструкция возвращает 0 с выставленным `*RDLen` и незаполненным буфером | низкая |
| Ф-3 | `I7565CPM.cpp:1349`, `1361–1362`, `1371` | Длина файла и смещение — 32-битный `long`, в оригинале 64-битные. Расходится на файлах от 2 ГиБ | справочно |
| Ф-4 | `Protocol.cpp:333`, `348` (вне проверяемой функции) | Писатель `.seg` — та же замена: общий доступ вместо монопольного. При занятом файле оригинал завершает чтение с кодом 16, реконструкция пишет файл и возвращает 0 | низкая |

## 1. Статическая сверка с оригиналом

По ассемблеру оригинала функция выглядит так (каждый выход, кроме последнего, предварительно вызывает `~CFile`):

```c
CFile file;                                                   // 0x180001755
slot = PORT[Port].slot;                                       // 0x180001768
if (slot >= 8 || g_nodeId[slot] == 0xFF) return 7;            // 0x180001771…0x180001787
if (g_pdo[slot][0x10][Node].flag == 1) return 40;             // 0x18000178d…0x1800017a7
sprintf_s(name, 0x32, "%d_%d_%04X_%02X.seg", slot, Node, Index, SubIndex);   // 0x1800017de…0x1800017ea
if (!file.Open(name, CFile::shareExclusive)) return 15;       // 0x1800017f0…0x180001819
if (Start >= file.GetLength()) return 22;                     // 0x18000181e…0x18000183e
if (Start + Len > file.GetLength())                           // 0x180001840…0x180001866, сумма 32-битная
  *RDLen = (DWORD)(file.GetLength() - Start);
else
  *RDLen = Len;
file.Seek(Start, CFile::begin);                               // 0x180001869…0x180001874
file.Read(RData, *RDLen);                                     // 0x180001879…0x180001884
file.Close();                                                 // 0x180001889…0x18000188e
return 0;
```

Раскладка стека оригинала: объект `CFile` (32 байта) в `[rsp+0x40]`, `name[50]` в `[rsp+0x60]`, cookie `/GS` в `[rsp+0x98]`. Аргументы: `rsi` — `RDLen`, `rbp` — `RData`, `rbx` — `Start`, `r8d` — `Len`.

| Оригинал | Реконструкция | Итог |
|---|---|---|
| `PORT[Port].slot < 8`, `g_nodeId[slot] != 0xFF`, иначе 7 | `CtxReady(ctx, NULL)`, иначе `CPM_MasterNotInit` | = |
| байт `g_pdo[slot][0x10][Node].flag == 1`, иначе продолжать | `req.pdo(CMD_SDO_READ, Node)->flag == REC_PENDING` | = |
| `sprintf_s(name, 0x32, "%d_%d_%04X_%02X.seg", slot, Node, Index, SubIndex)` | `sprintf` в `char name[0x32]`, `slot = 0` | = (см. §4) |
| `CFile::Open(name, shareExclusive)`, отказ — 15 | `fopen(name, "rb")`, `NULL` — 15 | ≠ Ф-1 |
| 64-битный `GetFileSize`; `Start >= len` — 22 | `fseek(END)` + `ftell` в `long`, приведение к `uint32_t` | = до 2 ГиБ, ≠ Ф-3 |
| 32-битная сумма `Start + Len`; усечение до `(u32)(len - Start)` | то же | = |
| `Seek(Start)`; `Read`: отказ — исключение | `fseek((long)Start)`; `fread`, результат не проверяется | ≠ Ф-2 |
| `Close()`, возврат 0 | `fclose`, возврат 0 | = |

Файловые вызовы оригинала — импорты из `mfc90.dll` по ординалам. Таблица импорта имён не содержит, методы опознаны по телам функций в `mfc90.dll` 9.0.30729.6161 — той версии, которую подставляет манифест на этой машине.

| Импортный thunk оригинала | Ординал `mfc90.dll` | Метод | Вызов Win32 внутри |
|---|---|---|---|
| `0x18000bf04` | `0x188` | `CFile::CFile` | — |
| `0x18000bef8` | `0x1457` | `CFile::Open` | `CreateFileA` |
| `0x18000bef2` | `0xb9e` | `CFile::GetLength` | `GetFileSize` |
| `0x18000beec` | `0x166f` | `CFile::Seek` | `SetFilePointer` |
| `0x18000bee6` | `0x1540` | `CFile::Read` | `ReadFile`, при отказе — исключение MFC |
| `0x18000bee0` | `0x5bf` | `CFile::Close` | `CloseHandle` |
| `0x18000befe` | `0x281` | `CFile::~CFile` | `Close()`, если файл ещё открыт |

Сборка копии по пресету `win64` прошла без предупреждений (`-Wall -Wextra -Werror`).

## 2. Дифференциальные прогоны

Обе DLL гоняются на одном харнессе с моком прошивки; файловые вызовы DLL идут в реальную файловую систему. Сравниваются код завершения процесса и логи `api`/`dev`. Написаны 23 целевых сценария, каждый — отдельный процесс. Итог: **13 совпадают, 10 расходятся**; три прохода подряд дают одинаковый результат.

| Сценарий | Стимул | Оригинал | Реконструкция | Итог |
|---|---|---|---|---|
| `f_basic` | файл 3000 Б: целиком, усечение, `Len=0`, границы `Start`, повторное чтение, нет файла | 0, `RDLen` 3000/1/0; 22; 15 | те же | = |
| `f_names` | 4 файла по маске и 3 приманки без ведущих нулей | 0; для приманок 15 | те же | = |
| `f_empty` | пустой файл | 22 при любом `Start` | то же | = |
| `f_dir` | вместо файла каталог с тем же именем | 15 | 15 | = |
| `f_noinit` | до `InitMaster`, после, после `ShutdownMaster` | 7; 0; 7 | те же | = |
| `f_pending` | SDO-чтение узла в полёте (non-block, мок молчит) | 40 для этого узла при любом Index, без файла и при `Start` за концом; чужой узел — по файлу; запись в полёте не влияет; после таймаута — 0 | те же | = |
| `f_seg_flow` | `SDOReadData(0x2100,2)` пишет `0_5_0021_02.seg`, затем `SDOReadFile` | Index `0x2100` — 15 (квирк имени); Index `0x0021` — 0, 3000/10 Б, 22 | те же | = |
| `f_shared` | файл открыт другим handle: на чтение, на запись, без sharing | 15; 15; 15; после закрытия 0 | **0** и данные; **0**; 15; 0 | ≠ Ф-1 |
| `f_len_max` | `Start=0`, `Len=0xFFFFFFFF` | 0, `RDLen=3000` | те же | = |
| `f_handles` | 900 вызовов (пути 0/22/15) | прирост handle'ов 0 | 0 | = |
| `f_len_wrap1` | `Start=1`, `Len=0xFFFFFFFF`, буфер 64 КБ | процесс завершён `0xE06D7363` | **0, `RDLen=4294967295`, буфер не тронут** | ≠ Ф-2 |
| `f_len_wrap2` | то же, `Start=2999` | `0xE06D7363` | **0, `RDLen=4294967295`, буфер не тронут** | ≠ Ф-2 |
| `f_len_wrap_big` | то же, буфер 16 МиБ | `0xE06D7363` | **0, `RDLen=4294967295`, буфер не тронут** | ≠ Ф-2 |
| `f_len_wrap3` | `Start=0xFFFFFF00`, `Len=0x200` (за концом файла) | 22 | 22 | = |
| `f_big2g` | файл 2 ГиБ − 1 | 0/16 Б; 0/15 Б; 22 | те же | = |
| `f_big` | файл 3 ГиБ | 0 и нули при `Start` 0, `0x7FFFFFF0`, `0x80000000`; 0/16 Б при `0xBFFFFFF0`; 22; 22 | первые два вызова те же; **0/16 Б, 0/32 Б, 0/16 Б — буфер не тронут**; 22 | ≠ Ф-3 |
| `f_big4g` | файл 4 ГиБ + 16 | 0 и нули при `Start` 0, `0xFFFFFFF0`, `0xFFFFFFFF`, `0x80000000` | **22** во всех четырёх | ≠ Ф-3 |
| `f_seg_shared` | писатель: `0_5_0021_02.seg` открыт другим handle во время `SDOReadData` | **16**, файл не записан; после освобождения 0/3000 | **0, `RDLen=3000`**, файл перезаписан; 0/3000 | ≠ Ф-4 |
| `f_rdata_null` | `RData=NULL`, `Len=10` | `0xE06D7363` | **0, `RDLen=5`** | ≠ Ф-2 |
| `f_rdata_null_big` | `RData=NULL`, `Len=3000` | `0xE06D7363` | **0, `RDLen=3000`** | ≠ Ф-2 |
| `f_rdata_ro` | `RData` — страница `PAGE_READONLY` | `0xE06D7363` | `0xC0000005` | ≠ Ф-2 |
| `f_rdlen_null` | `RDLen=NULL`, `Start` внутри файла | `0xC0000005` | `0xC0000005` | = |
| `f_rdlen_null_nofile` | `RDLen=NULL`, `Start` за концом и файла нет | 22; 15 | те же | = |

`0xE06D7363` — необработанное C++-исключение, `0xC0000005` — access violation.

Покрытие (`gcov`, инструментованная сборка): 16 сценариев `f_*` без падений плюс штатные `seg_read`, `sdo_rw`, `sdo_timeout`. Функция вызвана 964 раза, выполнены все строки и обе стороны каждого `if`: выходы 7 (2 раза), 40 (4), 15 (317), 22 (311), 0 (330, из них 19 с усечением `Len`). Три штатных сценария с оригиналом совпадают.

## 3. Расхождения

### Ф-1. Режим совместного доступа (низкая)

Оригинал открывает файл так:

```asm
1800017f0: xor   r9d,r9d          ; pException = NULL
1800017f8: lea   r8d,[r9+0x10]    ; nOpenFlags = 0x10 = shareExclusive
180001801: call  0x18000bef8      ; CFile::Open
```

Внутри `CFile::Open` (`mfc90.dll`: разбор флагов в `0x786d54dc…0x786d5523`, вызов `CreateFileA` в `0x786d559b`) флаги превращаются в `CreateFileA(name, GENERIC_READ, 0, …, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)`. Третий аргумент — режим sharing, для `0x10` он равен нулю, то есть файл открывается монопольно. `fopen(name, "rb")` открывает тот же файл с `FILE_SHARE_READ | FILE_SHARE_WRITE`.

Поэтому любой чужой открытый handle на `.seg`-файле в момент вызова даёт разные результаты: оригинал получает отказ и возвращает 15, реконструкция читает данные (`f_shared`). Если handle открыт без sharing — так открывает сам оригинал, — отказывают обе DLL. Пока оригинал держит файл, его больше никто не откроет; пока его держит реконструкция — откроют.

Реалистичные поводы: антивирус, индексатор поиска или клиент синхронизации каталога сканируют только что записанный `.seg`; само приложение держит файл открытым; второй поток приложения в этот момент внутри своего `SDOReadFile`. В оригинале все они дают 15, в реконструкции — 0.

### Ф-2. Ошибка чтения (низкая)

`CFile::Read` при отказе `ReadFile` бросает исключение MFC. Из экспорта оно выходит наружу, у вызывающей программы обработчика нет, и процесс завершается с `0xE06D7363`. Реконструкция результат `fread` не проверяет и возвращает 0; `*RDLen` к этому моменту уже выставлен, буфер не заполнен. Получается тихий ложный успех: вызывающий не может отличить его от прочитанных данных.

Подтверждено на трёх поводах. Все они — нарушение контракта вызывающим:

- `RData = NULL` при `Len > 0` — `f_rdata_null`, `f_rdata_null_big`;
- `RData` только для чтения — `f_rdata_ro` (реконструкция тоже падает, но с `0xC0000005`);
- `Start + Len ≥ 2³²` — `f_len_wrap1`, `f_len_wrap2`, `f_len_wrap_big`. 32-битная сумма в проверке усечения заворачивается, и `*RDLen` получает `Len ≈ 4 ГиБ`, хотя до конца файла меньше 3000 Б. Оригинал завершается исключением — по-видимому, `ReadFile` отказывает из-за длины, превышающей буфер; реконструкция возвращает 0 и `RDLen=4294967295` даже с буфером в 16 МиБ.

Тот же путь — настоящая ошибка ввода-вывода (сетевой каталог, неисправный носитель): в оригинале она завершает процесс, в реконструкции даёт 0 с нетронутым буфером. Этот случай не воспроизводился.

`RDLen = NULL` ведёт себя одинаково: обе DLL падают `0xC0000005` (`f_rdlen_null`), а на путях 22 и 15 записи нет (`f_rdlen_null_nofile`).

### Ф-3. Разрядность длины и смещения (справочно)

Оригинал использует 64-битные `GetFileSize` и `SetFilePointer` (со старшим словом). В реконструкции `flen`, аргумент `fseek` и результат `ftell` — 32-битные (`long` в Windows). Поведение системной `msvcrt.dll`, с которой слинкована сборка, на файлах разного размера (проверено прямыми вызовами `fseek`/`ftell` через ctypes):

| Размер файла | `fseek(f, 0, SEEK_END)` | `ftell(f)` |
|---|---|---|
| 2 ГиБ − 1 | 0 | `0x7FFFFFFF` |
| 2 ГиБ, 3 ГиБ | 0 | −1 (`0xFFFFFFFF`) |
| 4 ГиБ − 1 | −1 | −1 (`0xFFFFFFFF`) |
| 4 ГиБ, 4 ГиБ + 16, 6 ГиБ | −1 | 0 |

`fseek(f, (long)0x80000000, SEEK_SET)` возвращает −1 и позицию не меняет. Отсюда два случая:

- файл от 2 ГиБ до 4 ГиБ − 1: `flen = 0xFFFFFFFF`. При `Start ≥ 2³¹` `fseek` молча отказывает, позиция остаётся в конце, читается 0 байт, возвращается 0 с выставленным `RDLen`. У конца файла `RDLen` завышен: 32 вместо 16 при `Start=0xBFFFFFF0`, `Len=32` (файл 3 ГиБ, `f_big`).
- файл от 4 ГиБ: `flen = 0`, любая позиция считается за концом — 22 вместо данных (`f_big4g`).

Граница исправной работы — 2 ГиБ − 1 (`f_big2g` совпадает с оригиналом). Для `.seg`-файлов такие размеры нереалистичны, поэтому пункт справочный; он показан потому, что причина у него та же, что у Ф-1 и Ф-2.

### Ф-4. Писатель `.seg` (низкая, вне проверяемой функции)

Приём сегментов в оригинале (`0x180002fa0…0x180003180`) использует те же `CFile`. Первый сегмент открывает файл с флагами `0x1012` (`modeCreate | shareExclusive | modeReadWrite`, `0x180003031`), следующие — с `0x12` (`0x18000311b`), то есть тоже монопольно. При отказе в статус записи идёт `0x10`, и `SDOReadData` возвращает 16. В реконструкции (`Protocol.cpp:333`, `348`) это `fopen(name, "wb+")` и `fopen(name, "r+b")` с общим доступом; ветка с `CPM_MemAllocErr` есть, но при занятом файле не срабатывает.

Прогон `f_seg_shared`: при открытом чужом handle оригинал возвращает 16 и оставляет файл нетронутым, реконструкция возвращает 0 с `RDLen=3000` и перезаписывает файл. Если файл свободен, обе пишут одинаково (`f_seg_flow`, штатный `seg_read`).

### Как вернуть поведение оригинала

У всех четырёх пунктов одна причина — файловая часть переписана с Win32 API на `FILE*`. Ближе всего к оригиналу читать так же, как он: `CreateFileA(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)`, `GetFileSize` (64 бита), `SetFilePointer`, `ReadFile`, `CloseHandle`, а отказ `ReadFile` не оставлять без ответа. Ядро платформенно-независимое, поэтому эти вызовы — через прослойку в `platform/`, как `Sys::OpenFile`.

Если оставаться на `FILE*`: `_fsopen(name, "rb", _SH_DENYRW)` закрывает Ф-1, `_filelengthi64(_fileno(f))` и `_fseeki64(f, Start, SEEK_SET)` — Ф-3. Все три экспортируются системной `msvcrt.dll`; вариант не собирался.

Для Ф-2 это выбор политики: кода ошибки на этом пути в оригинале нет, процесс просто завершается. Как минимум не возвращать 0, когда ничего не прочитано. Если тихий отказ оставляется сознательно — пометить `[отступление от оригинала]`, как сделано для других отклонений. Для Ф-4 то же самое относится к `Protocol::onSdoReadSegment`.

## 4. Сопутствующие замечания

- **`slot = 0`.** В оригинале префикс имени — слот порта (`PORT[Port].slot`, 0…7). Для одного контекста это одно и то же. При нескольких одновременно инициализированных контекстах имена `.seg` разных портов совпадают (`0_<node>_<idx>_<sub>.seg`), и писатели перезаписывают чужие файлы; в оригинале они разнесены по слоту. По чтению кода: харнесс эту конфигурацию не покрывает, мок один на все порты.
- **`sprintf` вместо `sprintf_s(name, 0x32, …)`.** Различий нет: самое длинное имя — `7_255_FFFF_FF.seg`, 17 символов при буфере в 50.
- **Сравнение флага.** Оригинал сравнивает байт записи, реконструкция — `uint32_t flag`. Эквивалентно: флаг принимает только 0 и 1.
- **Комментарии в коде.** Адреса `0x1800017b3`, `0x1800017d1`, `0x180001839` и описание в шапке функции точны.
- **`ctx == NULL`.** Разыменовывается без проверки; у оригинала аналога нет — там номер порта, и любой `Port` даёт либо слот, либо 7. Не тестировалось: адаптер харнесса всегда создаёт контекст.
- **`Eds.cpp`.** Загрузка EDS в оригинале тоже идёт через `CFile` ([map.md](map.md), `FUN_180002240`), в реконструкции — через `FILE*`. Вероятно то же отступление, что Ф-1; не проверялось.
- **Разница API.** В оригинале номер порта выбирает и готовность, и слот; в ctx-API порта у функции нет. Это ожидаемое следствие смены API, к точности самой функции не относится и в прогонах не оценивалось.

## 5. Что не проверялось

- Реальное железо.
- Несколько одновременно открытых портов (слоты 1…7) и одновременные вызовы `SDOReadFile` из нескольких потоков.
- Файл на сетевом каталоге или сменном носителе, ошибка ввода-вывода при чтении.
- Пресеты `win32`, `linux32`, `linux64` — собирался только `win64`.
- Загрузка EDS (`Eds.cpp`) и остальные экспорты.
- Лежащая в папке `I7565CPM_rebuilt.dll` не запускалась: проверялась сборка из текущих исходников. Она совпадает с ней по размеру (758 159 Б); хеш другой — путь и время сборки.

## Приложение А. Сценарии

Сценарии `f_*` написаны для этой проверки и живут только во временной копии проекта: `C:\Users\user\AppData\Local\Temp\cpm_verify_sdrf\w\I7565CPM_reconstructed\test\`. Там же раннер `run_sdrf.py` — копия `run_edge.py` с другим списком сценариев. Харнесс и мок не менялись: в копии `scenarios.cpp` добавлены только `#include` и 23 записи в реестре. Логи прогонов — в `f_runs\<сценарий>_{orig,new}\`.

Файлы `.seg` создаёт сценарий под именем, которое строит сама DLL. Каждая строка `RF()` в логе содержит код возврата, `*RDLen` (маркер `0xA5A5A5A5`, если DLL его не тронула), первые 24 байта буфера и хеш всего буфера до и после вызова. Файлы от 2 ГиБ создаются без записи данных (`SetEndOfFile`): на NTFS они читаются как нули и места не занимают.

Полный текст `scenarios_sdrf.cpp` — в Приложении В.

## Приложение Б. Воспроизведение

Каталог `<scratch>` — `C:\Users\user\AppData\Local\Temp\cpm_verify_sdrf\w`. В нём лежат копия проекта, `re_scripts\mingw.toolchain.cmake` и копия оригинальной DLL.

```bash
W="$(cygpath -w "$LOCALAPPDATA/Temp/cpm_verify_sdrf/w")"
MSYS_NO_PATHCONV=1 docker run --rm -v "$W:/w" -w /w/I7565CPM_reconstructed cpm-dev \
  bash -c 'cmake . --preset win64 && cmake --build ../build-mingw -j'

cd "$LOCALAPPDATA/Temp/cpm_verify_sdrf/w/I7565CPM_reconstructed/test"
py -I run_sdrf.py                            # 23 сценария: код завершения процесса + расхождения логов
SDRF_VERBOSE=1 py -I run_sdrf.py f_shared    # то же + строки api.log оригинала
```

Покрытие — инструментованная сборка в `<scratch>\cov` (те же исходники, флаг `--coverage`), прогон сценариев на хосте с `GCOV_PREFIX` и `GCOV_PREFIX_STRIP=1`, затем в контейнере `x86_64-w64-mingw32-gcov -b -c CMakeFiles/I7565CPM_rebuilt.dir/I7565CPM.cpp.gcda` в каталоге сборки. Рецепт — в [test/README.md](../test/README.md).

## Приложение В. Текст `scenarios_sdrf.cpp`

Файл приведён как есть — для переноса в `test/` или повторения прогонов. В проект он не добавлялся.

<details>
<summary>test/scenarios_sdrf.cpp (развернуть)</summary>

```cpp
// scenarios_sdrf.cpp — [verify] целевые сценарии проверки реконструкции
// I7565CPM_SDOReadFile (оригинал: ординал 19 @ 0x180001710, 453 байта).
//
// СТОРОННЯЯ КОПИЯ: файл лежит только во временном каталоге проверки, в проект
// не добавлялся. Подключается из scenarios.cpp (реестр g_scenarios[]).
//
// Файлы .seg создаёт сам сценарий в рабочем каталоге процесса — с тем именем,
// которое строит SDOReadFile ("%d_%d_%04X_%02X.seg"); каркас файловые вызовы
// DLL не подменяет (Hook_CreateFileA пропускает всё, кроме COM).
// Каждая строка RF(): код возврата, *RDLen (0xA5A5A5A5, если DLL его не
// тронула), первые 24 байта буфера и FNV-хеш всего буфера до/после — так видно
// и данные, и запись за пределами RDLen, и «ничего не прочитано».
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "harness.h"

#define PORT 1
#define RF_MAGIC 0xA5A5A5A5u

static BYTE g_buf[65536];

static DWORD Fnv1a(const BYTE *p, DWORD n) {
  DWORD h = 0x811C9DC5u, i;
  for (i = 0; i < n; i++) {
    h ^= p[i];
    h *= 0x01000193u;
  }
  return h;
}

// паттерн со всеми значениями байта (в т.ч. 1a/0d/0a/00/ff — контроль бинарного режима)
static void FillPattern(BYTE *buf, DWORD n) {
  DWORD i;
  for (i = 0; i < n; i++)
    buf[i] = (BYTE)(i * 131 + (i >> 8) * 17 + (i >> 16));
}

static void MkFile(const char *name, const void *data, DWORD n) {
  FILE *f = fopen(name, "wb");
  if (!f) {
    ApiLog("!! MkFile(%s): fopen failed", name);
    return;
  }
  if (n)
    fwrite(data, 1, n, f);
  fclose(f);
}

// файл заданного размера без записи данных (NTFS: ValidDataLength = 0, чтение даёт нули)
static bool MkSparse(const char *name, LONGLONG size) {
  HANDLE h = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  LARGE_INTEGER li;
  BOOL ok;
  if (h == INVALID_HANDLE_VALUE)
    return false;
  li.QuadPart = size;
  ok = SetFilePointerEx(h, li, NULL, FILE_BEGIN) && SetEndOfFile(h);
  CloseHandle(h);
  return ok != FALSE;
}

static WORD RF(const char *tag, BYTE node, WORD idx, BYTE sub, DWORD start, DWORD len, BYTE *buf, int bufsz) {
  WORD r;
  DWORD rdlen = RF_MAGIC, h0, h1;
  int show;
  h0 = Fnv1a(buf, (DWORD)bufsz);
  r = g_api.SDOReadFile(PORT, node, idx, sub, start, len, &rdlen, buf);
  h1 = Fnv1a(buf, (DWORD)bufsz);
  show = rdlen < 24 ? (int)rdlen : 24;
  ApiLog("%s -> %d RDLen=%u RData=[%s] bufcrc=%08X->%08X", tag, r, rdlen, HexStr(buf, show), h0, h1);
  return r;
}

static void PrepBuf() { memset(g_buf, 0xCC, sizeof(g_buf)); }

//---------------------------------------------------------------------------//
// f_basic: файл найден — чтение целиком, с усечением по концу, Len=0, границы Start
//---------------------------------------------------------------------------//
static void sc_f_basic() {
  static BYTE data[3000];
  WORD r;
  InitPort(0);
  FillPattern(data, sizeof(data));
  MkFile("0_5_2100_02.seg", data, sizeof(data));

  PrepBuf();
  RF("rf(0,3000)", 5, 0x2100, 2, 0, 3000, g_buf, 4096);
  PrepBuf();
  RF("rf(0,4000) clamp", 5, 0x2100, 2, 0, 4000, g_buf, 4096);
  RF("rf(2999,1) last", 5, 0x2100, 2, 2999, 1, g_buf, 4096);
  RF("rf(2999,100)", 5, 0x2100, 2, 2999, 100, g_buf, 4096);
  RF("rf(1000,0)", 5, 0x2100, 2, 1000, 0, g_buf, 4096);
  RF("rf(0,0)", 5, 0x2100, 2, 0, 0, g_buf, 4096);
  PrepBuf();
  RF("rf(1,2999)", 5, 0x2100, 2, 1, 2999, g_buf, 4096);
  RF("rf(3000,1) eof", 5, 0x2100, 2, 3000, 1, g_buf, 4096);
  RF("rf(3001,1)", 5, 0x2100, 2, 3001, 1, g_buf, 4096);
  RF("rf(0xFFFFFFFF,1)", 5, 0x2100, 2, 0xFFFFFFFF, 1, g_buf, 4096);
  RF("rf(3000,0) eof len0", 5, 0x2100, 2, 3000, 0, g_buf, 4096);
  RF("rf missing", 5, 0x2101, 2, 0, 10, g_buf, 4096);
  RF("rf missing node", 6, 0x2100, 2, 0, 10, g_buf, 4096);
  PrepBuf();
  RF("rf(0,3000) again", 5, 0x2100, 2, 0, 3000, g_buf, 4096);  // файл закрыт и читается повторно
  RF("rf missing", 5, 0x2101, 2, 0, 10, g_buf, 4096);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_names: формат имени "%d_%d_%04X_%02X.seg" (дополнение нулями, десятичный Node)
//---------------------------------------------------------------------------//
static void sc_f_names() {
  WORD r;
  InitPort(0);
  MkFile("0_5_00AB_01.seg", "AB", 2);
  MkFile("0_0_0000_00.seg", "Z", 1);
  MkFile("0_255_FFFF_FF.seg", "Y", 1);
  MkFile("0_7_0010_05.seg", "X", 1);
  MkFile("0_05_0102_03.seg", "D", 1);  // приманки: Node/Sub/Index без ведущих нулей
  MkFile("0_8_102_03.seg", "D", 1);
  MkFile("0_9_0102_3.seg", "D", 1);
  PrepBuf();
  RF("rf 0x00AB/1", 5, 0x00AB, 1, 0, 10, g_buf, 256);
  RF("rf 0xAB0/1 (not 00AB)", 5, 0x0AB0, 1, 0, 10, g_buf, 256);
  RF("rf 0/0/0", 0, 0x0000, 0, 0, 10, g_buf, 256);
  RF("rf 255/FFFF/FF", 255, 0xFFFF, 0xFF, 0, 10, g_buf, 256);
  RF("rf 255/FFFF/FE", 255, 0xFFFF, 0xFE, 0, 10, g_buf, 256);
  RF("rf 7/0010/05", 7, 0x0010, 5, 0, 10, g_buf, 256);
  RF("rf decoy node pad", 5, 0x0102, 3, 0, 10, g_buf, 256);
  RF("rf decoy idx pad", 8, 0x0102, 3, 0, 10, g_buf, 256);
  RF("rf decoy sub pad", 9, 0x0102, 3, 0, 10, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_empty: пустой файл -> Start >= 0 -> 22 при любом Start (в т.ч. Start=0)
//---------------------------------------------------------------------------//
static void sc_f_empty() {
  WORD r;
  InitPort(0);
  MkFile("0_5_2100_02.seg", "", 0);
  PrepBuf();
  RF("rf empty (0,1)", 5, 0x2100, 2, 0, 1, g_buf, 256);
  RF("rf empty (0,0)", 5, 0x2100, 2, 0, 0, g_buf, 256);
  RF("rf empty (1,1)", 5, 0x2100, 2, 1, 1, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_dir: вместо файла — каталог с тем же именем -> открыть нельзя -> 15
//---------------------------------------------------------------------------//
static void sc_f_dir() {
  WORD r;
  InitPort(0);
  CreateDirectoryA("0_5_2100_02.seg", NULL);
  PrepBuf();
  RF("rf directory", 5, 0x2100, 2, 0, 10, g_buf, 256);
  RemoveDirectoryA("0_5_2100_02.seg");
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_noinit: мастер не инициализирован / остановлен -> 7 (файл есть)
//---------------------------------------------------------------------------//
static void sc_f_noinit() {
  WORD r;
  MkFile("0_5_2100_02.seg", "N", 1);
  PrepBuf();
  RF("rf no init", 5, 0x2100, 2, 0, 10, g_buf, 256);
  InitPort(0);
  RF("rf after init", 5, 0x2100, 2, 0, 10, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
  RF("rf after shutdown", 5, 0x2100, 2, 0, 10, g_buf, 256);
}

//---------------------------------------------------------------------------//
// f_pending: в полёте SDO-чтение (класс 0x10) этого узла -> 40;
//            чужой узел / класс 0x11 / после таймаута -> файл читается
//---------------------------------------------------------------------------//
static void sc_f_pending() {
  WORD r, rlen16 = 0xAAAA;
  DWORD rdlen;
  BYTE b[1100];
  BYTE wdata[4] = {0xDE, 0xAD, 0xBE, 0xEF};
  InitPort(0);
  g_api.SetFunctionTimeout(PORT, 400);
  MkFile("0_5_0A00_01.seg", "P", 1);
  MkFile("0_6_0A00_01.seg", "Q", 1);
  MkFile("0_7_1010_03.seg", "W", 1);

  g_cfg.silent[0x10] = true;  // мок молчит на SDO-чтение
  memset(b, 0xCC, sizeof(b));
  rdlen = 0;
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, b, 0);  // non-block: запрос в полёте
  ApiLog("SDOReadData(nb) -> %d RDLen=%u", r, rdlen);
  memset(b, 0xCC, sizeof(b));
  RF("rf pending same node", 5, 0x0A00, 1, 0, 10, b, 1100);
  RF("rf pending same node other idx", 5, 0x0B00, 1, 0, 10, b, 1100);
  RF("rf pending same node no file", 5, 0x0C00, 1, 0, 10, b, 1100);  // 40 раньше проверки файла
  RF("rf pending other node (file)", 6, 0x0A00, 1, 0, 10, b, 1100);
  RF("rf pending other node (no file)", 8, 0x0A00, 1, 0, 10, b, 1100);
  RF("rf pending eof", 5, 0x0A00, 1, 5, 10, b, 1100);  // 40 раньше 22

  g_cfg.silent[0x11] = true;  // и запись в полёте (класс 0x11) — на SDOReadFile не влияет
  rdlen = 0;
  r = g_api.SDOWriteData(PORT, 7, 0x1010, 3, 4, wdata, &rlen16, b, 0);
  ApiLog("SDOWriteData(nb) -> %d RDLen=%u", r, rlen16);
  RF("rf node7 write pending", 7, 0x1010, 3, 0, 10, b, 1100);

  g_cfg.silent[0x10] = false;
  rdlen = 0;
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, b, 1);  // дождался таймаута -> сброс записи
  ApiLog("SDOReadData(block) timeout -> %d RDLen=%u", r, rdlen);
  RF("rf after timeout", 5, 0x0A00, 1, 0, 10, b, 1100);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_seg_flow: сквозной путь — сегментированное чтение пишет .seg-файл, затем
//             SDOReadFile его читает (и квирк имени: Index старшим вперёд)
//---------------------------------------------------------------------------//
static void sc_f_seg_flow() {
  WORD r;
  DWORD rdlen;
  static BYTE b[4096];
  InitPort(0);
  g_api.SetFunctionTimeout(PORT, 1500);
  DeleteFileA("0_5_0021_02.seg");
  PrepBuf();
  RF("rf before read", 5, 0x0021, 2, 0, 3000, g_buf, 4096);  // файла ещё нет
  memset(b, 0, sizeof(b));
  rdlen = 0xAAAA;
  r = g_api.SDOReadData(PORT, 5, 0x2100, 2, &rdlen, b, 1);  // 3000 Б -> 0_5_0021_02.seg
  ApiLog("SDOReadData(0x2100,2) seg -> %d RDLen=%u crc=%08X", r, rdlen, Fnv1a(b, sizeof(b)));
  PrepBuf();
  RF("rf quirk idx 0x2100", 5, 0x2100, 2, 0, 3000, g_buf, 4096);  // имя 2100 != 0021
  PrepBuf();
  RF("rf real name 0x0021", 5, 0x0021, 2, 0, 3000, g_buf, 4096);
  PrepBuf();
  RF("rf real (0,4000)", 5, 0x0021, 2, 0, 4000, g_buf, 4096);
  RF("rf real (2990,100)", 5, 0x0021, 2, 2990, 100, g_buf, 4096);
  RF("rf real (3000,1)", 5, 0x0021, 2, 3000, 1, g_buf, 4096);
  PrepBuf();
  RF("rf real (0,2999)", 5, 0x0021, 2, 0, 2999, g_buf, 4096);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_shared: файл открыт другим handle во время вызова. Оригинал открывает
//           CFile::Open(shareExclusive) -> CreateFileA(..., dwShareMode = 0)
//---------------------------------------------------------------------------//
static void sc_f_shared() {
  const char *nm = "0_5_2100_02.seg";
  HANDLE h;
  WORD r;
  InitPort(0);
  MkFile(nm, "SHARED!", 7);
  PrepBuf();
  RF("rf free", 5, 0x2100, 2, 0, 10, g_buf, 256);

  h = CreateFileA(nm, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
  ApiLog("holder read/share-all -> %lu", (unsigned long)GetLastError());
  RF("rf held by reader", 5, 0x2100, 2, 0, 10, g_buf, 256);
  CloseHandle(h);

  h = CreateFileA(nm, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  ApiLog("holder write/share-rw -> %lu", (unsigned long)GetLastError());
  RF("rf held by writer", 5, 0x2100, 2, 0, 10, g_buf, 256);
  CloseHandle(h);

  h = CreateFileA(nm, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);  // так открывает сам оригинал
  ApiLog("holder read/share-none -> %lu", (unsigned long)GetLastError());
  RF("rf held exclusive", 5, 0x2100, 2, 0, 10, g_buf, 256);
  CloseHandle(h);

  RF("rf released", 5, 0x2100, 2, 0, 10, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_len_max: Len = 0xFFFFFFFF без переполнения -> RDLen усекается до конца файла
//---------------------------------------------------------------------------//
static void sc_f_len_max() {
  static BYTE data[3000];
  WORD r;
  InitPort(0);
  FillPattern(data, sizeof(data));
  MkFile("0_5_2100_02.seg", data, sizeof(data));
  PrepBuf();
  RF("rf (0,0xFFFFFFFF)", 5, 0x2100, 2, 0, 0xFFFFFFFF, g_buf, 65536);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

// Start + Len переполняет 32 бита: (u32)(Start+Len) <= flen -> *RDLen = Len (~4 ГиБ),
// хотя до конца файла < 3000 Б. Оригинал: CFile::Read -> ReadFile(buf, Len) не
// проверяет весь диапазон -> CFileException из экспорта. Каждый случай — свой процесс.
static void lenWrap(BYTE *buf, int bufsz, const char *tag, DWORD start, DWORD len) {
  static BYTE data[3000];
  WORD r;
  InitPort(0);
  FillPattern(data, sizeof(data));
  MkFile("0_5_2100_02.seg", data, sizeof(data));
  RF(tag, 5, 0x2100, 2, start, len, buf, bufsz);
  ApiLog("survived");
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

static void sc_f_len_wrap1() { PrepBuf(); lenWrap(g_buf, 65536, "rf (1,0xFFFFFFFF) wrap, buf 64K", 1, 0xFFFFFFFF); }
static void sc_f_len_wrap2() { PrepBuf(); lenWrap(g_buf, 65536, "rf (2999,0xFFFFFFFF) wrap, buf 64K", 2999, 0xFFFFFFFF); }
static void sc_f_len_wrap3() { PrepBuf(); lenWrap(g_buf, 65536, "rf (0xFFFFFF00,0x200) wrap+eof, buf 64K", 0xFFFFFF00, 0x200); }

static BYTE g_big[16 * 1024 * 1024];  // 16 МиБ: буфер больше файла на порядки
static void sc_f_len_wrap_big() { memset(g_big, 0xCC, sizeof(g_big)); lenWrap(g_big, sizeof(g_big), "rf (1,0xFFFFFFFF) wrap, buf 16M", 1, 0xFFFFFFFF); }

//---------------------------------------------------------------------------//
// f_handles: утечки handle'ов нет — счётчик до/после 3x300 вызовов (0 / 22 / 15)
//---------------------------------------------------------------------------//
static void sc_f_handles() {
  typedef BOOL(WINAPI *T_GetProcessHandleCount)(HANDLE, PDWORD);
  T_GetProcessHandleCount getCnt = (T_GetProcessHandleCount)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetProcessHandleCount");
  DWORD hc0 = 0, hc1 = 0, rdlen;
  int i;
  WORD r, sum = 0;
  InitPort(0);
  MkFile("0_5_2100_02.seg", "H", 8);
  if (getCnt)
    getCnt(GetCurrentProcess(), &hc0);
  for (i = 0; i < 300; i++) {
    memset(g_buf, 0xCC, 64);
    rdlen = RF_MAGIC;
    r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 8, &rdlen, g_buf);
    sum = (WORD)(sum + r + (rdlen == 8 ? 0 : 1));
    rdlen = RF_MAGIC;
    r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 8, 8, &rdlen, g_buf);
    sum = (WORD)(sum + r + (rdlen != RF_MAGIC ? 1 : 0));
    rdlen = RF_MAGIC;
    r = g_api.SDOReadFile(PORT, 5, 0x2101, 2, 0, 8, &rdlen, g_buf);
    sum = (WORD)(sum + r + (rdlen != RF_MAGIC ? 1 : 0));
  }
  if (getCnt)
    getCnt(GetCurrentProcess(), &hc1);
  ApiLog("900 calls: sum=%d handles delta=%ld", sum, (long)hc1 - (long)hc0);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// f_big: файл 3 ГиБ (Start >= 2^31): оригинал — 64-битные Seek/GetLength,
//        реконструкция — long (32 бита) в fseek
//---------------------------------------------------------------------------//
static void sc_f_big() {
  const char *nm = "0_5_2100_02.seg";
  WORD r;
  bool ok;
  InitPort(0);
  ok = MkSparse(nm, 0x00000000C0000000LL);
  ApiLog("file 3 GiB created -> %d", ok ? 1 : 0);
  PrepBuf();
  RF("rf big (0,16)", 5, 0x2100, 2, 0, 16, g_buf, 256);
  RF("rf big (0x7FFFFFF0,32)", 5, 0x2100, 2, 0x7FFFFFF0, 32, g_buf, 256);
  PrepBuf();
  RF("rf big (0x80000000,16)", 5, 0x2100, 2, 0x80000000, 16, g_buf, 256);
  PrepBuf();
  RF("rf big (0xBFFFFFF0,32)", 5, 0x2100, 2, 0xBFFFFFF0, 32, g_buf, 256);
  RF("rf big (0xC0000000,16) eof", 5, 0x2100, 2, 0xC0000000, 16, g_buf, 256);
  RF("rf big (0xFFFFFFFF,16)", 5, 0x2100, 2, 0xFFFFFFFF, 16, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
  DeleteFileA(nm);
}

//---------------------------------------------------------------------------//
// f_big4g: файл 4 ГиБ + 16: ftell (long) не влезает
//---------------------------------------------------------------------------//
static void sc_f_big4g() {
  const char *nm = "0_5_2100_02.seg";
  WORD r;
  bool ok;
  InitPort(0);
  ok = MkSparse(nm, 0x0000000100000010LL);
  ApiLog("file 4GiB+16 created -> %d", ok ? 1 : 0);
  PrepBuf();
  RF("rf huge (0,16)", 5, 0x2100, 2, 0, 16, g_buf, 256);
  RF("rf huge (0xFFFFFFF0,32)", 5, 0x2100, 2, 0xFFFFFFF0, 32, g_buf, 256);
  RF("rf huge (0xFFFFFFFF,16)", 5, 0x2100, 2, 0xFFFFFFFF, 16, g_buf, 256);
  RF("rf huge (0x80000000,16)", 5, 0x2100, 2, 0x80000000, 16, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
  DeleteFileA(nm);
}

//---------------------------------------------------------------------------//
// f_big2g: файл 2 ГиБ - 1 — верхняя граница, где long ещё хватает
//---------------------------------------------------------------------------//
static void sc_f_big2g() {
  const char *nm = "0_5_2100_02.seg";
  WORD r;
  bool ok;
  InitPort(0);
  ok = MkSparse(nm, 0x000000007FFFFFFFLL);
  ApiLog("file 2GiB-1 created -> %d", ok ? 1 : 0);
  RF("rf 2g-1 (0,16)", 5, 0x2100, 2, 0, 16, g_buf, 256);
  PrepBuf();
  RF("rf 2g-1 (0x7FFFFFF0,32)", 5, 0x2100, 2, 0x7FFFFFF0, 32, g_buf, 256);
  RF("rf 2g-1 (0x7FFFFFFF,16) eof", 5, 0x2100, 2, 0x7FFFFFFF, 16, g_buf, 256);
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
  DeleteFileA(nm);
}

//---------------------------------------------------------------------------//
// f_seg_shared: писатель .seg (RX-поток) при занятом файле. Оригинал открывает
//   CFile::Open(name, modeCreate|shareExclusive|modeReadWrite) (0x180003031),
//   реконструкция — fopen(name, "wb+")
//---------------------------------------------------------------------------//
static void sc_f_seg_shared() {
  static BYTE b[4096];
  const char *nm = "0_5_0021_02.seg";
  HANDLE h;
  WORD r;
  DWORD rdlen;
  InitPort(0);
  g_api.SetFunctionTimeout(PORT, 1500);
  MkFile(nm, "x", 1);
  h = CreateFileA(nm, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  ApiLog("holder open -> %lu", (unsigned long)GetLastError());
  memset(b, 0, sizeof(b));
  rdlen = 0xAAAA;
  r = g_api.SDOReadData(PORT, 5, 0x2100, 2, &rdlen, b, 1);  // 3000 Б -> 0_5_0021_02.seg
  ApiLog("SDOReadData(0x2100,2) seg, file held -> %d RDLen=%u crc=%08X", r, rdlen, Fnv1a(b, sizeof(b)));
  CloseHandle(h);
  RF("rf after held write", 5, 0x0021, 2, 0, 10, b, 4096);
  memset(b, 0, sizeof(b));
  rdlen = 0xAAAA;
  r = g_api.SDOReadData(PORT, 5, 0x2100, 2, &rdlen, b, 1);  // файл свободен
  ApiLog("SDOReadData(0x2100,2) seg, file free -> %d RDLen=%u crc=%08X", r, rdlen, Fnv1a(b, sizeof(b)));
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// Нештатные указатели (каждый сценарий — отдельный процесс)
//---------------------------------------------------------------------------//
static void sc_f_rdata_null() {
  WORD r;
  DWORD rdlen = RF_MAGIC;
  InitPort(0);
  MkFile("0_5_2100_02.seg", "NULL!", 5);
  ApiLog("before: RData=NULL Len=10");
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 10, &rdlen, NULL);
  ApiLog("rf RData=NULL -> %d RDLen=%u", r, rdlen);
}

static void sc_f_rdata_null_big() {
  static BYTE data[3000];
  WORD r;
  DWORD rdlen = RF_MAGIC;
  InitPort(0);
  FillPattern(data, sizeof(data));
  MkFile("0_5_2100_02.seg", data, sizeof(data));
  ApiLog("before: RData=NULL Len=3000");
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 3000, &rdlen, NULL);
  ApiLog("rf RData=NULL big -> %d RDLen=%u", r, rdlen);
}

// RData — страница только для чтения: ReadFile в неё не пишет
static void sc_f_rdata_ro() {
  WORD r;
  DWORD rdlen = RF_MAGIC;
  BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
  InitPort(0);
  MkFile("0_5_2100_02.seg", "RO!!", 4);
  ApiLog("before: RData=PAGE_READONLY Len=4");
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 4, &rdlen, ro);
  ApiLog("rf RData=readonly -> %d RDLen=%u", r, rdlen);
}

static void sc_f_rdlen_null() {
  WORD r;
  InitPort(0);
  MkFile("0_5_2100_02.seg", "LEN!", 4);
  PrepBuf();
  ApiLog("before: RDLen=NULL");
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 4, NULL, g_buf);
  ApiLog("rf RDLen=NULL -> %d RData=[%s] bufcrc=%08X", r, HexStr(g_buf, 4), Fnv1a(g_buf, 256));
}

// RDLen = NULL, но записи в *RDLen не должно быть (22 и 15 возвращаются раньше)
static void sc_f_rdlen_null_nofile() {
  WORD r;
  InitPort(0);
  PrepBuf();
  MkFile("0_5_2100_02.seg", "LEN!", 4);
  ApiLog("before: RDLen=NULL, Start>=flen");
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 4, 4, NULL, g_buf);
  ApiLog("rf RDLen=NULL eof -> %d bufcrc=%08X", r, Fnv1a(g_buf, 256));
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 4, 0, 4, NULL, g_buf);
  ApiLog("rf RDLen=NULL missing -> %d bufcrc=%08X", r, Fnv1a(g_buf, 256));
}
```

</details>
