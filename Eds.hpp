#ifndef EDS_HPP
#define EDS_HPP

//=========================================================================//
// РАБОТА С EDS-ФАЙЛАМИ                                                    //
//=========================================================================//
// 1) Парсер файла (EDS_FILE + EdsInit/EdsLoadFile/EdsGetValue/EdsParseValue):
//    чтение файла в память и поиск значений секций с поддержкой $NODEID.
// 2) EdsRunner — состояние асинхронного конфигурирования узла (параметры
//    + фоновый поток). Само конфигурирование (ConfigureFromEDS) остаётся в
//    I7565CPM.cpp: оно управляет мастером через экспортируемые API
//    (AddNode/SetSYNC_List/SetEMCY_List/...), без контекста ему не жить.
// Оригинал: g_edsParam[8] @0x1800121B0 (шаг 0x106), g_syncStatus[8]
// @0x1805332B0, g_syncThread[8] @0x1805332C0, KillSyncThread FUN_180002740.

#include <stdint.h>
#include <string.h>    // memset/strcpy/strlen/strstr/memcpy
#include <stdio.h>     // fopen_s/fread/fseek
#include <stdlib.h>    // strtoul
#include "Thread.hpp"  // поток конфигуратора (windows.h — внутри обёртки)

// Параметры EDS-конфигурации узла. Заполняет I7565CPM_EDS_Load до старта.
// [рефакторинг] поле slot из оригинальной записи удалено: в реконструкции
// EdsThreadProc получает весь контекст, поле было только записываемым.
typedef struct {
    char    path[0x100];
    uint8_t node;
    uint16_t delay;
    uint16_t timeout;
} EDS_PARAM;

// Разбор значения с поддержкой "$NODEID+0x600" / "$nodeid+600" / "$NodeID +
// 0x200" (регистр каждого символа не важен) / "0x600+$NODEID" (число до '+') /
// "0x1A" / "42".
// Возврат оригинала (FUN_1800024c0): 0 — значение разобрано, *out записано;
// 0x33 — '$' стоит не перед словом NODEID, либо '$NODEID' найден (node != 0),
// а '+' в строке нет — тогда *out не меняется. Не числовая строка ошибкой
// не считается (strtoul даёт 0).
typedef struct {
    char     path[0x100];
    char    *data;      // содержимое файла
    uint32_t size;
    uint32_t nodeId;    // node-id для подстановки $NODEID
} EDS_FILE;

inline void EdsInit(EDS_FILE *evt, const char *path)
{
    memset(evt->path, 0, 0x100);
    strcpy(evt->path, path);                        // оригинал без ограничения длины
    evt->size = 0;
}

inline void EdsLoadFile(EDS_FILE *evt)
{
    FILE *f;
    char tmp[1000];
    size_t n;
    uint32_t total = 0;

    evt->data = NULL;
    evt->size = 0;
    if (fopen_s(&f, evt->path, "r") != 0)
        return;
    while (!feof(f)) {
        n = fread(tmp, 1, 1000, f);
        if (ferror(f)) { fclose(f); return; }
        total += (uint32_t)n;
    }
    evt->size = total;
    fseek(f, 0, SEEK_SET);
    evt->data = (char *)malloc(total);
    if (evt->data) {
        fread(evt->data, 1, total, f);
        fclose(f);
    }
}

// Поиск значения ключа в секции EDS. Возвращает длину значения (0 = не найдено).
inline uint16_t EdsGetValue(EDS_FILE *evt, const char *section, const char *key, char *out)
{
    char *pSec, *pKey, *pBr, *pEq, *pNl, *p;
    size_t lSec = strlen(section), lKey = strlen(key);
    uint16_t n;

    pSec = strstr(evt->data, section);
    if (!pSec) return 0;
    pBr = strstr(pSec + lSec, "[");
    pKey = strstr(pSec + lSec, key);
    if (!pKey) return 0;
    if (!pBr && pKey) return 0;
    pEq = strstr(pKey + lKey, "=");
    if (!pEq) return 0;
    p = pEq + 1;
    pNl = strstr(p, "\n");
    if (!pNl) return 0;
    while (p < pNl && *p == ' ') p++;
    n = (uint16_t)(pNl - p);
    memcpy(out, p, n);
    out[n] = 0;
    return n;
}

inline uint16_t EdsParseValue(EDS_FILE *evt, const char *s, uint32_t *out)
{
    static const char up[6] = { 'N', 'O', 'D', 'E', 'I', 'D' };
    static const char lo[6] = { 'n', 'o', 'd', 'e', 'i', 'd' };
    char buf[32] = {0};
    const char *p = s;
    uint8_t add = 0;
    size_t i, k, from, n = strlen(s);

    for (i = 0; i < n; i++) {
        if (s[i] != '$')
            continue;
        for (k = 0; k < 6; k++) {                 // посимвольно, регистр не важен
            if (s[i + 1 + k] != up[k] && s[i + 1 + k] != lo[k])
                return 0x33;                      // '$' не перед NODEID (0x1800025be)
        }
        add = (uint8_t)evt->nodeId;
        break;
    }
    if (add) {
        p = NULL;
        for (i = 0; i < n; i++) {
            if (s[i] == '+') {
                p = s + i + 1;
                while (*p == ' ') p++;
                break;
            }
        }
        if (!p)
            return 0x33;                          // '$NODEID' без '+' — *out не меняется (0x1800025be)
    }
    if (*p == '$') {                              // "<число>+$NODEID": число стоит до '+'
        from = (s[0] == '0' && s[1] == 'x') ? 2 : 0;
        for (i = from; i < n && s[i] != ' ' && s[i] != '+'; i++)
            ;
        if (i - from >= sizeof(buf))
            return 0x33;
        memcpy(buf, s + from, i - from);
        *out = strtoul(buf, NULL, from ? 16 : 10) + add;
        return 0;
    }
    *out = strtoul((p[0] == '0' && p[1] == 'x') ? p + 2 : p, NULL,
                   (p[0] == '0' && p[1] == 'x') ? 16 : 10) + add;
    return 0;
}

//=========================================================================//

// Состояние асинхронного EDS-конфигурирования одного контекста.
class EdsRunner {
public:
    EdsRunner() : status(0) {}

    void killThread(void)             // оригинал KillSyncThread FUN_180002740
    {
        thread.kill();                // «старый» код выхода сохраняется — как в оригинале
        status = 0;
    }

    EDS_PARAM  param;             // путь/узел/задержки — заполняет I7565CPM_EDS_Load
    uint16_t   status;            // 0 = готово; 0x28='(' = выполняется; иначе код ошибки
    Thread     thread;
};

#endif // EDS_HPP
