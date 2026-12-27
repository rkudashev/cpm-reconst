#ifndef EDS_HPP
#define EDS_HPP

//=========================================================================//
// РАБОТА С EDS-ФАЙЛАМИ                                                     //
//=========================================================================//
// 1) Парсер файла (EDS_FILE + EdsInit/EdsLoadFile/EdsGetValue/EdsParseValue):
//    чтение файла в память и поиск значений секций с поддержкой $NODEID.
// 2) EdsRunner — состояние асинхронного конфигурирования узла (параметры
//    + фоновый поток). Само конфигурирование (EdsLoad/ConfigureFromEDS —
//    EdsConfig.cpp) управляет мастером через экспортируемые API
//    (AddNode/SetSYNC_List/SetEMCY_List/...); здесь только парсер и
//    EdsRunner, без CPM_CTX.
// Оригинал: g_edsParam[8] @0x1800121B0 (шаг 0x106), g_syncStatus[8]
// @0x1805332B0, g_syncThread[8] @0x1805332C0, KillSyncThread FUN_180002740.
// Реализация — Eds.cpp; здесь только контракты.

#include <stdint.h>
#include "Thread.hpp"  // поток конфигуратора

// Параметры EDS-конфигурации узла. Заполняет I7565CPM_EDS_Load до старта.
// [рефакторинг] поле slot из оригинальной записи удалено: в реконструкции
// EdsThreadProc получает весь контекст, поле было только записываемым.
typedef struct {
  char path[0x100];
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
  char path[0x100];
  char *data;  // содержимое файла
  uint32_t size;
  uint32_t nodeId;  // node-id для подстановки $NODEID
} EDS_FILE;

void EdsInit(EDS_FILE *evt, const char *path);  // путь без NUL-гарантии, size = 0
void EdsLoadFile(EDS_FILE *evt);                // файл в память (data = malloc, size)
uint16_t EdsGetValue(EDS_FILE *evt, const char *section, const char *key,
                     char *out);                                      // длина значения (0 = не найдено)
uint16_t EdsParseValue(EDS_FILE *evt, const char *s, uint32_t *out);  // 0 ок / 0x33

//=========================================================================//

// Состояние асинхронного EDS-конфигурирования одного контекста.
class EdsRunner {
 public:
  EdsRunner();            // статус «готово»
  void killThread(void);  // оригинал KillSyncThread FUN_180002740

  EDS_PARAM param;  // путь/узел/задержки — заполняет I7565CPM_EDS_Load
  uint16_t status;  // 0 = готово; 0x28='(' = выполняется; иначе код ошибки
  Thread thread;
};

#endif  // EDS_HPP
