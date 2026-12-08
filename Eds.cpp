//=========================================================================//
// РАБОТА С EDS-ФАЙЛАМИ (реализация)                                        //
//=========================================================================//
// Парсер файла (EdsInit/EdsLoadFile/EdsGetValue/EdsParseValue): чтение
// файла в память и поиск значений секций с поддержкой $NODEID. Само
// конфигурирование (ConfigureFromEDS) остаётся в I7565CPM.cpp: оно
// управляет мастером через экспортируемые API.

#include "Eds.hpp"

#include <stdio.h>  // fread/fseek
#include <stdlib.h> // strtoul/malloc
#include <string.h> // memset/strcpy/strlen/strstr/memcpy
#include "Sys.hpp"  // Sys::OpenFile (fopen_s на Windows / fopen на Linux)

void EdsInit(EDS_FILE *evt, const char *path) {
  memset(evt->path, 0, 0x100);
  strcpy(evt->path, path);  // оригинал без ограничения длины
  evt->size = 0;
}

void EdsLoadFile(EDS_FILE *evt) {
  FILE *f;
  char tmp[1000];
  size_t n;
  uint32_t total = 0;

  evt->data = NULL;
  evt->size = 0;
  f = Sys::OpenFile(evt->path, "r");
  if (!f)
    return;
  while (!feof(f)) {
    n = fread(tmp, 1, 1000, f);
    if (ferror(f)) {
      fclose(f);
      return;
    }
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
uint16_t EdsGetValue(EDS_FILE *evt, const char *section, const char *key, char *out) {
  char *pSec, *pKey, *pBr, *pEq, *pNl, *p;
  size_t lSec = strlen(section), lKey = strlen(key);
  uint16_t n;

  pSec = strstr(evt->data, section);
  if (!pSec)
    return 0;
  pBr = strstr(pSec + lSec, "[");
  pKey = strstr(pSec + lSec, key);
  if (!pKey)
    return 0;
  if (!pBr && pKey)
    return 0;
  pEq = strstr(pKey + lKey, "=");
  if (!pEq)
    return 0;
  p = pEq + 1;
  pNl = strstr(p, "\n");
  if (!pNl)
    return 0;
  while (p < pNl && *p == ' ')
    p++;
  n = (uint16_t)(pNl - p);
  memcpy(out, p, n);
  out[n] = 0;
  return n;
}

uint16_t EdsParseValue(EDS_FILE *evt, const char *s, uint32_t *out) {
  static const char up[6] = {'N', 'O', 'D', 'E', 'I', 'D'};
  static const char lo[6] = {'n', 'o', 'd', 'e', 'i', 'd'};
  char buf[32] = {0};
  const char *p = s;
  uint8_t add = 0;
  size_t i, k, from, n = strlen(s);

  for (i = 0; i < n; i++) {
    if (s[i] != '$')
      continue;
    for (k = 0; k < 6; k++) {  // посимвольно, регистр не важен
      if (s[i + 1 + k] != up[k] && s[i + 1 + k] != lo[k])
        return 0x33;  // '$' не перед NODEID (0x1800025be)
    }
    add = (uint8_t)evt->nodeId;
    break;
  }
  if (add) {
    p = NULL;
    for (i = 0; i < n; i++) {
      if (s[i] == '+') {
        p = s + i + 1;
        while (*p == ' ')
          p++;
        break;
      }
    }
    if (!p)
      return 0x33;  // '$NODEID' без '+' — *out не меняется (0x1800025be)
  }
  if (*p == '$') {  // "<число>+$NODEID": число стоит до '+'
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
                 (p[0] == '0' && p[1] == 'x') ? 16 : 10) +
         add;
  return 0;
}

//=========================================================================//

EdsRunner::EdsRunner() : status(0) {
  // [оригинал] g_edsParam — нули BSS до первого I7565CPM_EDS_Load; EDS_Load
  // пишет path без гарантии NUL, так что нулевая инициализация важна.
  memset(&param, 0, sizeof(param));
}

void EdsRunner::killThread(void)  // оригинал KillSyncThread FUN_180002740
{
  // [отступление от оригинала] TerminateThread заменён кооперативной
  // остановкой: тело потока само выходит между шагами ConfigureFromEDS,
  // kill() дожидается его выхода (до одного блокирующего API-вызова).
  // «Старый» код выхода оригинала наружу не наблюдался — статус нулится
  // здесь, как и раньше.
  thread.kill();
  status = 0;
}
