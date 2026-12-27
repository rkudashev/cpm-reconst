//=========================================================================//
// КОНФИГУРИРОВАНИЕ УЗЛА ПО EDS-ФАЙЛУ (EdsConfig.cpp)                       //
//=========================================================================//
// Сценарий I7565CPM_EDS_Load: параметр -> поток (или текущий поток при
// BlockMode=1) -> ConfigureFromEDS. Узел настраивается через экспортируемые
// API (AddNode, NMTChangeState, SetSYNC_List, SetEMCY_List, InstallPDO_List)
// — как в оригинале; сам парсер EDS-файла ничего не знает о контексте
// (Eds.hpp/.cpp). Вызван из I7565CPM.cpp; контракт EdsLoad — в CpmCtx.hpp.

#include <stdint.h>
#include <stdio.h>   // sprintf
#include <stdlib.h>  // free
#include <string.h>  // memcpy/memset/strlen

#include "I7565CPM.h"
#include "CpmCtx.hpp"
#include "Sys.hpp"  // Sys::MsSleep/WideToMbs

static uint16_t ConfigureFromEDS(CPM_CTX *ctx);
static uint32_t EdsThreadProc(void *param);  // ThreadFn: конвенцию вызова подбирает Thread.cpp

// Загружает EDS-файл и в фоне (или в текущем потоке при BlockMode=1)
// настраивает узел: AddNode -> [1005] SYNC -> [1014] EMCY -> RPDO 0x1400+i
// -> TPDO 0x1800+i. Код в g_syncStatus: 0=ok, 0x28=выполняется,
// 0x32=файл не прочитан, 0x33=нет секции [1000].
// BlockMode=0 — как остальные неблокирующие вызовы: запуск потока ->
// CPM_Processing (41), пока выполняется -> CPM_Wait (40), затем итог
// из g_syncStatus (0 либо код ошибки). Утилита CPMUtility опрашивает
// именно эти коды (40/41 -> повтор по таймеру), см. docs/utility_scenarios.md.
uint16_t EdsLoad(CPM_CTX *ctx, uint8_t Node, char *FilePath, uint16_t DelayTime, uint16_t ResTimeout,
                  uint8_t BlockMode) {
  EDS_PARAM *edsParam;

  edsParam = &ctx->eds.param;
  if (((char *)FilePath)[0] == '\0' || ((char *)FilePath)[1] == '\0') {
    // широкая строка — преобразовать (оригинал wcstombs_s; её результат
    // не проверяется — 0x18000b946: файл просто не найдётся, статус 0x32).
    // Sys::WideToMbs = wcstombs_s(_TRUNCATE) на Windows / wcstombs на Linux.
    (void)Sys::WideToMbs(edsParam->path, 0x100, (const wchar_t *)FilePath);
  } else {
    memcpy(edsParam->path, FilePath, strlen(FilePath));  // как в оригинале: без NUL
  }
  edsParam->node = Node;
  edsParam->delay = DelayTime;
  edsParam->timeout = ResTimeout;

  if (!BlockMode) {
    // [asm 0xba31] статус читается ДО KillSyncThread; '(' -> CPM_Wait (40)
    uint16_t saved = ctx->eds.status;
    if (saved != 0) {
      if (saved == DEV_PROCESSING)
        return CPM_Wait;  // 40 — уже выполняется (async)
      ctx->eds.killThread();
      return saved;
    }
    if (ctx->eds.thread.idle()) {
      ctx->eds.status = DEV_PROCESSING;
      ctx->eds.thread.start(EdsThreadProc, ctx);
      return CPM_Processing;  // [asm 0xba77] mov eax,0x29 — запущено
    }
  } else {
    uint16_t saved = ctx->eds.status;
    if (saved == DEV_PROCESSING) {
      while (ctx->eds.status == DEV_PROCESSING)
        Sys::MsSleep(1);
      saved = ctx->eds.status;  // перечитать итог конфигурации
      ctx->eds.killThread();
      return saved;
    }
    if (saved != 0) {
      // [оригинал] «липкий» статус: 50/51… держится до следующего запуска
      ctx->eds.killThread();
      return saved;
    }
    if (ctx->eds.thread.idle()) {
      ConfigureFromEDS(ctx);
      // [asm 0xba26] block-путь возвращает g_syncStatus после конфигурации
      return ctx->eds.status;
    }
  }
  ctx->eds.killThread();
  return CPM_NoError;
}

//*****************************************************************************

// Установка одного PDO из EDS-секций: параметры связи — [base+i]
// (COB-ID sub1, transmission type sub2, (TPDO) event timer sub5),
// а MAPPING — из ПАРНОЙ секции [base+0x200+i] ([1600+i]/[1A00+i]):
// число записей из её sub0, значения из её sub1..N.
// Возврат: 1 — секции [base+i sub1] нет: список PDO закончился (оригинал
// 0x18000aecc / 0x18000b31e), 0 — PDO установлен либо пропущен.
static int EdsInstallPdo(CPM_CTX *ctx, uint8_t node, uint16_t baseIdx, uint16_t pdoNo, uint8_t rxTx, EDS_FILE *eds) {
  char sec[20], valueBuf[100] = {0};  // [оригинал] обнулённый буфер 100 Б
  uint16_t mapIdx = baseIdx + 0x200;
  uint32_t cobid = 0, txType = 0xFF, evTimer = 0, cnt, map[8];
  uint16_t j;

  sprintf(sec, "[%04Xsub1]", baseIdx);
  if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0)
    return 1;  // конец списка PDO
  if (EdsParseValue(eds, valueBuf, &cobid) != 0)
    return 0;  // 0x18000af17: значение не разобрано — PDO пропускается
  memset(map, 0, sizeof(map));
  if (cobid >= 0x800 || cobid == 0)
    return 0;

  sprintf(sec, "[%04Xsub2]", baseIdx);
  txType = 0xFF;
  if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) != 0)
    if (EdsParseValue(eds, valueBuf, &txType) != 0)
      txType = 0xFF;  // 0x18000afa1: не разобрано — 0xFF

  evTimer = 0;
  if (rxTx == 1) {  // TPDO: event timer в sub5
    sprintf(sec, "[%04Xsub5]", baseIdx);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) != 0)
      if (EdsParseValue(eds, valueBuf, &evTimer) != 0)
        evTimer = 0;  // 0x18000b47b: не разобрано — 0
  }

  sprintf(sec, "[%04Xsub0]", mapIdx);
  if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 || EdsParseValue(eds, valueBuf, &cnt) != 0 || cnt == 0 ||
      cnt >= 9) {
    I7565CPM_InstallPDO_List(ctx, node, (uint16_t)cobid, rxTx, pdoNo, (uint8_t)txType, (uint16_t)evTimer, 0, map, 1);
    return 0;
  }
  for (j = 1; j <= cnt; j++) {
    sprintf(sec, "[%04Xsub%d]", mapIdx, j);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 || EdsParseValue(eds, valueBuf, &map[j - 1]) != 0) {
      I7565CPM_InstallPDO_List(ctx, node, (uint16_t)cobid, rxTx, pdoNo, (uint8_t)txType, (uint16_t)evTimer, (uint8_t)(j - 1),
                               map, 1);
      return 0;
    }
  }
  I7565CPM_InstallPDO_List(ctx, node, (uint16_t)cobid, rxTx, pdoNo, (uint8_t)txType, (uint16_t)evTimer, (uint8_t)cnt, map,
                           1);
  return 0;
}

// Фоновая настройка по EDS-файлу (оригинал FUN_18000ABE0 / 18000B7A0 / B800)
// [отступление от оригинала] кооперативная остановка: TerminateThread
// (KillSyncThread) убивал поток в произвольной точке, в т.ч. посреди
// WriteFile очередного PDO. Теперь тело само выходит между шагами (стоп-флаг
// ставит EdsRunner::killThread); статус здесь не трогается — killThread
// обнулит его после join, наблюдаемый результат тот же. Выход по остановке —
// после текущего шага, т.е. killThread ждёт не дольше одного блокирующего
// API-вызова (ограничен funcTimeout).
static uint16_t ConfigureFromEDS(CPM_CTX *ctx) {
  EDS_PARAM *edsParam = &ctx->eds.param;
  EDS_FILE eds;
  char valueBuf[100] = {0};  // [оригинал] обнулённый буфер 100 Б
  uint16_t i;
  uint16_t result;

  // [рефакторинг] данные файла освобождаются при любом выходе; в оригинале
  // ранние возвраты их теряли (docs/eds_refactoring_plan.md п.3)
  struct EdsDataGuard {
    EDS_FILE &f;
    ~EdsDataGuard() { free(f.data); }
  } guard{eds};
  memset(&eds, 0, sizeof(eds));
  eds.nodeId = edsParam->node;
  EdsInit(&eds, edsParam->path);
  EdsLoadFile(&eds);
  if (eds.size == 0 || eds.data == NULL) {
    ctx->eds.status = 0x32;
    return 0x32;
  }

  result = I7565CPM_AddNode(ctx, edsParam->node, 2, edsParam->delay, edsParam->timeout, 1);
  if (result != 0) {
    ctx->eds.status = (uint16_t)result;
    return result;
  }

  if (ctx->eds.thread.stopRequested()) {
    return 0;
  }

  if (EdsGetValue(&eds, "[1000]", "DefaultValue", valueBuf) == 0) {
    ctx->eds.status = 0x33;
    return 0x33;
  }

  I7565CPM_NMTChangeState(ctx, edsParam->node, 1, 1);  // запустить узел

  // [1005] SYNC COB-ID — обязательна; значение не разобрано -> 0x33, стоп
  if (ctx->eds.thread.stopRequested()) {
    return 0;
  }
  if (EdsGetValue(&eds, "[1005]", "DefaultValue", valueBuf) != 0) {
    uint32_t val = 0;
    if (EdsParseValue(&eds, valueBuf, &val) != 0) {
      ctx->eds.status = 0x33;
      return 0x33;
    }  // 0x18000ad73
    result = I7565CPM_SetSYNC_List(ctx, edsParam->node, (uint16_t)val, 1);
    if (result != 0) {
      ctx->eds.status = result;
      return result;
    }
  }

  // [1014] EMCY COB-ID — необязательна, значение 1..0x7FF
  if (ctx->eds.thread.stopRequested()) {
    return 0;
  }
  if (EdsGetValue(&eds, "[1014]", "DefaultValue", valueBuf) != 0) {
    uint32_t val = 0;
    if (EdsParseValue(&eds, valueBuf, &val) != 0) {
      ctx->eds.status = 0x33;
      return 0x33;
    }  // 0x18000add9
    if (val <= 0x7FF && val != 0) {
      result = I7565CPM_SetEMCY_List(ctx, edsParam->node, (uint16_t)val, 1);
      if (result != 0) {
        ctx->eds.status = result;
        return result;
      }
    }
  }

  for (i = 0; i < 0x200; i++) {  // RPDO: [1400+i]; первая отсутствующая [sub1] — конец списка
    if (ctx->eds.thread.stopRequested()) {
      return 0;
    }
    if (EdsInstallPdo(ctx, edsParam->node, 0x1400 + i, (uint16_t)(i + 1), 0, &eds))
      break;
  }
  for (i = 0; i < 0x200; i++) {  // TPDO: [1800+i] — то же
    if (ctx->eds.thread.stopRequested()) {
      return 0;
    }
    if (EdsInstallPdo(ctx, edsParam->node, 0x1800 + i, (uint16_t)(i + 1), 1, &eds))
      break;
  }

  ctx->eds.status = 0;
  return CPM_NoError;
}

// поток настройки по EDS (оригинал FUN_18000B7A0)
static uint32_t EdsThreadProc(void *param) {
  CPM_CTX *ctx = (CPM_CTX *)param;  // [рефакторинг] контекст вместо &PORT_ENTRY
  ConfigureFromEDS(ctx);
  return 0;
}
