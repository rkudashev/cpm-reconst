# План реструктуризации EDS-модуля

## 1. Цель и мотивация

Сейчас логика работы с EDS-файлами разрезана между двумя модулями:

- **`Eds.hpp` / `Eds.cpp`** — парсер INI/EDS-файлов (`EDS_FILE`, `EDS_PARAM`, `EdsInit`, `EdsLoadFile`, `EdsGetValue`, `EdsParseValue`) и хранилище состояния запуска (`EdsRunner`).
- **`I7565CPM.cpp`** (~1810 строк, §5, строки ~1565–1788) — сам сценарий конфигурирования узла (`EdsInstallPdo`, `ConfigureFromEDS`, `EdsThreadProc`) и тело экспортируемой функции `I7565CPM_EDS_Load`.

### Проблемы текущей структуры
1. **Смешение слоёв и циклическая зависимость:** `I7565CPM.cpp` (слой экспортируемого C-API) содержит прикладную логику EDS-конфигурирования и напрямую зависит от `EdsRunner`, а `Eds.hpp` по смыслу завязан на `ConfigureFromEDS` / `EdsThreadProc` из `I7565CPM.cpp`.
2. **Перегруженный `I7565CPM.cpp`:** ~230 строк бизнес-логики EDS находятся внутри файла экспортируемых C-API обёрток.
3. **Утечки памяти в `ConfigureFromEDS`:** ручной `free(eds.data)` повторяется 6 раз, но пропущен на ветках раннего выхода при ошибках `I7565CPM_AddNode`, отсутствии секции `[1000]`, ошибках `I7565CPM_SetSYNC_List` и `I7565CPM_SetEMCY_List`.

---

## 2. Целевая архитектура слоёв

Важно **не** смешивать `CPM_CTX` и C-API в `Eds.cpp`: нижний слой (`Eds.hpp/.cpp`) должен оставаться чистым и переиспользуемым парсером/раннером, ничего не знающим про `CPM_CTX` и функции `I7565CPM_*`.

```text
  I7565CPM.cpp  (экспортируемый C-API, CtxCreate / CtxDestroy / CtxReady)
       │
       ├──► EdsConfig.cpp  (сценарий ConfigureFromEDS, EdsInstallPdo, EdsThreadProc, EdsLoad)
       │        │
       ▼        ▼
     CpmCtx.hpp  (внутренняя структура CPM_CTX + объявление EdsLoad)
       │
       ├──► ComPort.hpp   (транспорт)
       ├──► Protocol.hpp  (протокол, ReqTable, EventHub, Thread)
       └──► Eds.hpp/.cpp  (чистый парсер EDS_FILE + EdsRunner — без зависимости от CPM_CTX)
```

---

## 3. Пошаговый план

### Шаг 1. Создать внутренний заголовок `CpmCtx.hpp`
Вынести определение `struct CPM_CTX` из `I7565CPM.cpp` (строки 59–66) во внутренний заголовок `CpmCtx.hpp`, чтобы и `I7565CPM.cpp`, и `EdsConfig.cpp` видели устройство контекста, не дублируя его:

```cpp
#ifndef CPMCTX_HPP
#define CPMCTX_HPP

#include <stdint.h>
#include "ComPort.hpp"
#include "Protocol.hpp"
#include "Eds.hpp"

typedef struct CPM_CTX {
  ComPort com;     // транспорт: привязывается I7565CPM_InitMaster'ом
  Protocol proto;  // протокол: фреймер + записи + события + ядро команды
  EdsRunner eds;   // EDS-конфигурирование: параметр + статус + поток

  CPM_CTX() : proto(com) {}
} CPM_CTX;

uint16_t EdsLoad(CPM_CTX *ctx, uint8_t node, char *filePath,
                 uint16_t delayTime, uint16_t resTimeout, uint8_t blockMode);

#endif  // CPMCTX_HPP
```

> `CtxReady(ctx, &node)` остаётся внутри `I7565CPM.cpp` — он используется экспортируемыми C-API функциями.

---

### Шаг 2. Создать `EdsConfig.cpp`
Перенести из `I7565CPM.cpp` (§5, строки ~1565–1788) в новый файл **`EdsConfig.cpp`**:

1. Подключить заголовки:
   ```cpp
   #include <stdint.h>
   #include <stdio.h>   // sprintf
   #include <stdlib.h>  // free
   #include <string.h>  // memcpy/memset/strlen

   #include "I7565CPM.h"
   #include "CpmCtx.hpp"
   #include "Sys.hpp"
   ```
2. Перенести `static int EdsInstallPdo(...)` без изменения логики.
3. Перенести `static uint16_t ConfigureFromEDS(CPM_CTX *ctx)` и обернуть `eds.data` в локальный RAII-гард:
   ```cpp
   struct EdsDataGuard {
     EDS_FILE &f;
     ~EdsDataGuard() { free(f.data); }
   } guard{eds};
   ```
   Удалить все 6 ручных `free(eds.data)` — утечки на ранних `return` закроются автоматически.
4. Перенести `static uint32_t EdsThreadProc(void *param)`.
5. Перенести тело `I7565CPM_EDS_Load` (строки 1572–1620) в функцию:
   ```cpp
   uint16_t EdsLoad(CPM_CTX *ctx, uint8_t node, char *filePath,
                    uint16_t delayTime, uint16_t resTimeout, uint8_t blockMode);
   ```

---

### Шаг 3. Обновить `I7565CPM.cpp`
1. Подключить `#include "CpmCtx.hpp"` (он уже включает `ComPort.hpp`, `Protocol.hpp`, `Eds.hpp`).
2. Удалить `typedef struct CPM_CTX { ... } CPM_CTX;` и forward-объявления `ConfigureFromEDS` / `EdsThreadProc`.
3. Свести `I7565CPM_EDS_Load` к короткой C-API обёртке:
   ```cpp
   uint16_t CALLBACK I7565CPM_EDS_Load(CPM_CTX *ctx, uint8_t Node, char *FilePath, uint16_t DelayTime, uint16_t ResTimeout,
                                       uint8_t BlockMode) {
     if (!CtxReady(ctx, NULL))
       return CPM_MasterNotInit;
     return EdsLoad(ctx, Node, FilePath, DelayTime, ResTimeout, BlockMode);
   }
   ```
4. Удалить `EdsInstallPdo`, `ConfigureFromEDS`, `EdsThreadProc` из `I7565CPM.cpp`.

---

### Шаг 4. Добавить `EdsConfig.cpp` в `CMakeLists.txt`
В `set(LIB_SOURCES ...)` добавить строку:
```cmake
    I7565CPM.cpp          # контекст и экспортируемые функции C-API
    EdsConfig.cpp         # сценарий конфигурирования узла по EDS-файлу
```

---

### Шаг 5. Проверка и приёмка
1. Собрать `win64` без предупреждений (`-Wall -Wextra -Werror`).
2. Прогнать тестовый набор (особенно сценарии `eds` и `u_eds_new`) и убедиться в полном совпадении `log.api.log`.
3. Убедиться, что `Eds.hpp` и `Eds.cpp` не включают `CpmCtx.hpp` и `I7565CPM.h` (кроме кодов ошибок, если нужны — сейчас в `Eds.cpp` они вообще не требуются).
4. Обновить комментарии в `Eds.hpp` (убрать упоминание, что `ConfigureFromEDS` остаётся в `I7565CPM.cpp`) и при необходимости обновить `docs/class_diagram.drawio`.
