//*****************************************************************************
//
//  I7565CPM.cpp - Реконструкция исходного кода I7565CPM.dll (ICP DAS)
//
//  Восстановлено методом реверс-инжиниринга из I7565CPM.dll
//  (x64, PE, ImageBase 0x180000000, FileVersion 2.0.4.0, сборка VS2008/MFC).
//
//  Метод: декомпиляция всех 229 функций (Ghidra 11.3.2) + точечная
//  дизассемблика (capstone) для констант протокола. Оригинал использовал
//  MFC (CWinApp/CString/CFile); здесь чистый Win32 — поведение сохранено.
//
//  Структура кода:
//    Protocol.hpp/.cpp — протокол: кодек кадров, записи, события, ядро команды
//      (реализации ядра разнесены ещё по Sys/Thread/ProtocolDefs/ReqTable/
//       EventHub/ComPort/Eds .cpp; *.hpp — только контракты)
//    §1  Контекст мастера (CPM_CTX = ComPort + Protocol + EdsRunner)
//    §2  RX-поток (байты -> Protocol::assembleFrames, тик -> Protocol::tick)
//    §3  Экспортируемые функции API
//    §4  ISR и очереди событий
//    §5  EDS-конфигуратор
//    §6  -> platform/win/WinDll.cpp (точка входа DLL)
//
//*****************************************************************************
//
//  Протокол COM-порта (формат кадров, рукопожатие, коды статусов) —
//  в шапке ProtocolDefs.hpp; полная документация — docs/protocol.md.
//
//*****************************************************************************

#include <stdint.h>  // uint8_t/uint16_t/uint32_t
#include <new>       // std::nothrow для CtxCreate
#include <string.h>  // memcpy (CRT)
#include <stdlib.h>  // malloc/free/wcstombs_s (CRT)
#include <stdio.h>   // sprintf/fopen (.seg-файлы)

// [рефакторинг] windows.h напрямую не включается: транспорт — ComPort,
// потоки — Thread, время — Sys.hpp, точка входа — platform/win/WinDll.cpp. Все *.hpp —
// только контракты; windows.h остался в реализациях (Sys/Thread/ComPort/Eds .cpp).
#include "I7565CPM.h"
#include "Protocol.hpp"  // протокол: кодек + записи + события + ядро команды
#include "Eds.hpp"  // парсер EDS-файла + EdsRunner
#include "Sys.hpp"  // Sys::MsSleep/Sys::TickMs (Sleep/GetTickCount — внутри обёртки)

#ifdef _MSC_VER
#pragma comment(lib, "winmm.lib")  // mingw: линкуется через -lwinmm
#endif

//=========================================================================//
// §1. КОНТЕКСТ МАСТЕРА                                                     //
//=========================================================================//

// [рефакторинг] Глобальное состояние оригинала (таблица портов PORT_TABLE[256],
// слоты 0..7, общие на все слоты очереди событий) перенесено в per-port
// структуру CPM_CTX: один контекст = один открытый COM-порт со своим полным
// набором состояния. Понятие «слот» исчезло — внутри контекста всегда
// slot = 0. Протокольная часть (кодек, записи, события, ядро команды,
// nodeId/funcTimeout) живёт в Protocol (Protocol.hpp); транспорт — ComPort
// (ComPort.hpp); EDS-конфигурирование — EdsRunner (Eds.hpp).
typedef struct CPM_CTX {
  ComPort com;  // транспорт: привязывается I7565CPM_InitMaster'ом
  Protocol proto;  // протокол: фреймер + записи + события + ядро команды
  EdsRunner eds;  // EDS-конфигурирование: параметр + статус + поток

  CPM_CTX() : proto(com) {
  }  // протокол получает транспорт этого контекста
} CPM_CTX;

static CPM_CTX *CtxCreate(void);
static void CtxDestroy(CPM_CTX *ctx);

static uint16_t ConfigureFromEDS(CPM_CTX *ctx, uint8_t port);
static uint32_t EdsThreadProc(void *param);  // ThreadFn: конвенцию вызова подбирает Thread.cpp

// Инициализацию состояния выполняют конструкторы: nodeId=0xFF и
// funcTimeout=1000 — Protocol, таблицы записей — ReqTable, события и
// очереди — EventHub (все — Protocol.hpp).
static CPM_CTX *CtxCreate(void) {
  CPM_CTX *ctx = new (std::nothrow) CPM_CTX();  // конструкторы Queue/ComPort/ReqTable выполняются

  if (ctx == NULL)
    return NULL;
  if (!ctx->proto.req.ok()) {  // calloc таблиц не удался
    CtxDestroy(ctx);
    return NULL;
  }
  return ctx;
}

static void CtxDestroy(CPM_CTX *ctx) {
  if (ctx == NULL)
    return;
  if (ctx->com.port() != 0) {  // порт привязан — закрыть
    ctx->com.killRx();
    ctx->eds.killThread();
    ctx->com.close();
  }
  delete ctx;  // таблицы освободит ~ReqTable
}

// Проверить, что порт инициализирован; вернуть node-id мастера.
static uint16_t CheckMaster(CPM_CTX *ctx, uint8_t *pNode) {
  if (ctx->proto.nodeId == DEV_EMPTY) {  // [рефакторинг] было: slot >= 8 || nodeId[slot]==0xFF
    if (pNode)
      *pNode = DEV_EMPTY;
    return CPM_MasterNotInit;  // 7
  }
  if (pNode)
    *pNode = ctx->proto.nodeId;
  return CPM_NoError;
}
//=========================================================================//
// §2. RX-ПОТОК                                                             //
//=========================================================================//

// Транспортный цикл (оригинал FUN_1800035A0): байты из порта -> фреймер
// Protocol::assembleFrames, неудачное чтение -> Protocol::rxFailed (сброс накопителя
// за 10 неудач), каждый тик — диспетчеризация ISR и keepalive
// (Protocol::tick, каждое 5-е обращение). Состояние фреймера — внутри
// Protocol; при каждом старте потока сбрасывается resetRx() (в оригинале
// acc/state были локальными переменными потока).
static uint32_t RxThreadProc(void *param) {
  CPM_CTX *ctx = (CPM_CTX *)param;  // [рефакторинг] контекст вместо &portNo
  uint8_t rbuf[512];
  uint16_t n;

  for (;;) {
    // [отступление от оригинала] кооперативная остановка: TerminateThread
    // оригинала (KillRxThread) убивал поток в произвольной точке — сейчас
    // тело само выходит, killRx() дожидается выхода (до ~1 мс: шаг цикла
    // ограничен Sys::MsSleep(1) внизу).
    if (ctx->com.rxStopRequested())
      return 0;

    if (ctx->com.read(&n, rbuf) == 0) // считали байты из com
      ctx->proto.assembleFrames(rbuf, n); // собираем фреймы из массива байт
    else
      ctx->proto.rxFailed();
    ctx->proto.tick();

    Sys::MsSleep(1);
  }
}

//=========================================================================//
// §3. ЭКСПОРТИРУЕМЫЕ ФУНКЦИИ                                               //
//=========================================================================//

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetVersion
// Возвращает версию DLL: 0xCC = 204 => 2.04 (FileVersion 2.0.4.0)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetVersion(void) {
  return 0xCC;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_SetFunctionTimeout
//*****************************************************************************
void CALLBACK I7565CPM_SetFunctionTimeout(CPM_CTX *ctx, uint8_t ComPort, uint32_t FunTimeout) {
  if (!ctx->com.bound(ComPort))
    return;
  if (ctx->proto.nodeId != DEV_EMPTY)
    ctx->proto.funcTimeout = FunTimeout;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InitMaster
// Команда {':',3,0x02,Node,BaudRate}; COM всегда открывается на 921600 бод,
// выбор скорости (0..7 => 10k..1000k) передаётся устройству.
// Non-block после отправки -> CPM_Processing (41): слот остаётся не
// инициализированным, пока следующий (block) вызов не дождётся ответа.
// Неудача рукопожатия -> CPM_ComPortErr (3).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_InitMaster(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t BaudRate,
                                      uint8_t BlockMode) {
  uint8_t tx[8], status;
  uint32_t rlen;
  uint8_t rdata[1100];
  uint16_t result;
  REQ_REC *rec;

  if (ctx->com.port() != 0) {  // [рефакторинг] порт открыт (оригинал: slot < 8, 8 = закрыт)
    if (ctx->proto.nodeId != DEV_EMPTY)
      return CPM_NoError;  // уже инициализирован — сразу 0 (0x18000bc62)
    // порт открыт, но мастер ещё не инициализирован (предыдущий вызов был
    // non-block либо не дождался ответа): дождаться висящего запроса, ничего
    // не посылая и не трогая RX-поток (0x18000bc7a..0x18000bd14)
    rec = ctx->proto.req.pdo(CMD_INIT_MASTER, Node);
    if (rec->flag == REC_PENDING) {
      for (;;) {
        result = ctx->proto.checkResponse(CMD_INIT_MASTER, Node, &status, &rlen, rdata);
        if (result == CPM_NoError) {
          if (status == 0)
            ctx->proto.nodeId = Node;
          return status;
        }
        if (result == CPM_Processing) {
          uint16_t c = ctx->proto.cancelRequest(CMD_INIT_MASTER, Node);
          if (c != 0)
            return c;  // результат отмены как есть
        } else if (result != CPM_Wait) {
          return result;
        }
        Sys::MsSleep(1);
        if (!BlockMode)
          return CPM_Wait;  // 40
      }
    }
  } else {
    result = ctx->com.open(ComPort, 0xE1000);  // 921600
    if (result != 0)
      return result;
  }

  if (ctx->com.rxActive())
    ctx->com.killRx();

  // ASCII-рукопожатие: "$00M\0" -> ответ должен начинаться с "!007565CPM"
  {
    uint8_t req[5] = {'$', '0', '0', 'M', 0x00};
    uint8_t rb[512];
    uint16_t rn;
    uint16_t tryN;
    if (ctx->com.write(5, req) != 0)
      return CPM_ComPortErr;
    Sys::MsSleep(10);
    for (tryN = 0; tryN < 10; tryN++) {
      if (ctx->com.read(&rn, rb) == 0 && rb[0] == '!' && rb[1] == '0' && rb[2] == '0' &&
          rb[3] == '7' && rb[4] == '5' && rb[5] == '6' && rb[6] == '5' && rb[7] == 'C' &&
          rb[8] == 'P' && rb[9] == 'M')
        break;
      Sys::MsSleep(5);
    }
    if (tryN == 10)
      return CPM_ComPortErr;  // [оригинал 0x18000bd61] любая неудача рукопожатия -> 3
  }

  // команда инициализации
  tx[0] = FRAME_MARK;
  tx[1] = 3;
  tx[2] = CMD_INIT_MASTER;
  tx[3] = Node;
  tx[4] = BaudRate;
  markPending(ctx->proto.req.pdo(CMD_INIT_MASTER, Node));
  result = ctx->com.write(5, tx);
  if (result != 0)
    return result;

  ctx->proto.resetRx();  // фреймер с нуля при каждом старте потока (были локальные переменные)
  ctx->com.startRx(RxThreadProc, ctx);
  result = ctx->proto.cancelRequest(CMD_INIT_MASTER, Node);
  if (result != 0)
    return result;

  if (!BlockMode)
    return CPM_Processing;  // 41 (0x18000be9c)

  for (;;) {
    result = ctx->proto.checkResponse(CMD_INIT_MASTER, Node, &status, &rlen, rdata);
    if (result == CPM_NoError) {
      if (status == 0)
        break;
      if (status != DEV_PROCESSING)
        return status;
    } else if (result == CPM_Processing) {
      uint16_t c = ctx->proto.cancelRequest(CMD_INIT_MASTER, Node);
      if (c != 0)
        return c;
      Sys::MsSleep(1);
      continue;
    } else if (result != CPM_Wait) {
      return result;
    }
    Sys::MsSleep(1);
  }
  ctx->proto.nodeId = Node;
  return status;  // 0 (0x18000be97)
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ShutdownMaster
// Команда {':',1,0x03}; при успехе полностью освобождает слот.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ShutdownMaster(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t tx[3];
  uint16_t w;

  if (CheckMaster(ctx, NULL) != 0)
    return CPM_MasterNotInit;

  tx[0] = FRAME_MARK;
  tx[1] = 0x01;
  tx[2] = SHUTDOWN_TAG;
  w = ctx->com.write(3, tx);
  if (w != 0)
    return w;  // [оригинал 0x180003bb0] 39 либо 38

  // [отступление от оригинала] killRx теперь ДОЖИДАЕТСЯ выхода RX-потока
  // (оригинал: TerminateThread в произвольной точке — поток мог писать в
  // очереди параллельно со сбросом ниже). После killRx() сброс безопасен.
  ctx->com.killRx();
  ctx->proto.nodeId = DEV_EMPTY;

  ctx->proto.req.resetAll();  // очистить все записи ожидания (граница pdo — см. ReqTable.hpp)
  ctx->proto.hub.resetForShutdown();  // события 0..2 и очереди, кроме qBoot — [protocol.md §8 п.3]

  ctx->com.close();
  return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_MasterSendBootupMsg
// [особенность оригинала] CheckResponse для класса 0x49 ищет ответ в чужой
// записи событий g_evt[slot*3+9] (0x180001592): у неё t0 = 0, поэтому после
// ошибки записи (запись ожидания остаётся помеченной) следующий вызов сразу
// возвращает CPM_Timeout (35), не ожидая таймаута.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_MasterSendBootupMsg(CPM_CTX *ctx, uint8_t ComPort, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  return ctx->proto.cmdVoid(CMD_MASTER_BOOTUP, node, 0, NULL, 0,
                            ctx->proto.req.pdo(CMD_MASTER_BOOTUP, node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetCANStatus
// Единственная функция, помечающая запись без предпроверки (перезапускает
// запрос); TX id = 0, но запись адресуется node-id мастера.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetCANStatus(CPM_CTX *ctx, uint8_t ComPort, uint8_t *bStatus) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status;
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;

  {
    uint8_t tx[4];
    uint16_t c;
    tx[0] = FRAME_MARK;
    tx[1] = 2;
    tx[2] = CMD_GET_CAN_STATUS;
    tx[3] = 0;
    markPending(ctx->proto.req.pdo(CMD_GET_CAN_STATUS, node));
    result = ctx->com.write(4, tx);
    if (result != 0)
      return result;
    c = ctx->proto.cancelRequest(CMD_GET_CAN_STATUS, node);
    if (c != 0)
      return c;
  }

  for (;;) {
    result = ctx->proto.checkResponse(CMD_GET_CAN_STATUS, node, &status, &rlen, bStatus);
    if (result == CPM_NoError) {
      if (status != DEV_PROCESSING)
        return status;  // [оригинал 0x180003b0f] байт статуса устройства
    } else if (result == CPM_Processing) {
      uint16_t c = ctx->proto.cancelRequest(CMD_GET_CAN_STATUS, node);
      if (c != 0)
        return c;
    } else if (result != CPM_Wait) {
      return result;
    }
    Sys::MsSleep(1);
  }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetMasterMode
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetMasterMode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Mode,
                                         uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  // TX без байта узла: {':',2,0x06,Mode} (запись ожидания — по node)
  return ctx->proto.cmdVoid(CMD_SET_MASTER_MODE, node, 0, &Mode, 1,
                            ctx->proto.req.pdo(CMD_SET_MASTER_MODE, node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetMasterMode
// *Mode <- data[0] при статусе 0
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetMasterMode(CPM_CTX *ctx, uint8_t ComPort, uint8_t *Mode,
                                         uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  // TX без байта узла: {':',1,0x07}
  result = ctx->proto.cmdData(CMD_GET_MASTER_MODE, node, 0, NULL, 0,
                              ctx->proto.req.pdo(CMD_GET_MASTER_MODE, node), BlockMode, false,
                              rdata, &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0)
    *Mode = rdata[0];
  return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetFirmwareVersion
// *Fir_Ver <- LE16(data[0..1]) при статусе 0
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetFirmwareVersion(CPM_CTX *ctx, uint8_t ComPort, uint16_t *Fir_Ver,
                                              uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  // TX без байта узла: {':',1,0x05}
  result = ctx->proto.cmdData(CMD_GET_FIRMWARE_VER, node, 0, NULL, 0,
                              ctx->proto.req.pdo(CMD_GET_FIRMWARE_VER, node), BlockMode, false,
                              rdata, &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0)
    *Fir_Ver = get_le16(rdata, 0);
  return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_EDS_Load — см. §5
//*****************************************************************************

// очистка всех записей узла Node в таблице g_pdo (после Remove*)
static void ClearNodeRecords(CPM_CTX *ctx, uint8_t node) {
  int c;
  REQ_REC *result;
  for (c = 0; c < 42; c++) {
    result = ctx->proto.req.pdo((uint16_t)(c + 1), node);
    result->flag = REC_FREE;
    result->status = DEV_EMPTY;
    result->len = 0;
    if (result->buf) {
      free(result->buf);
      result->buf = NULL;
    }
  }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_AddNode
// [семантика оригинала, из asm 0x4650] pre-check (flag==1): доставка ->
// возвращается БАЙТ СТАТУСА; Processing -> отмена, при успехе -> CPM_Wait(40);
// Wait+non-block -> 40. Отправка: ComWrite/отмена пробрасываются;
// non-block -> CPM_Processing (41); block-цикл: доставка со статусом '('
// продолжает ожидание, иначе возвращается статус.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_AddNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t AddMode,
                                   uint16_t DelayTime, uint16_t ResTimeout, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, params[5], rdata[1100];
  uint32_t rlen;
  uint16_t result, c;
  REQ_REC *rec;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.pdo(CMD_ADD_NODE, Node);

  if (rec->flag == REC_PENDING) {
    for (;;) {
      result = ctx->proto.checkResponse(CMD_ADD_NODE, Node, &status, &rlen, rdata);
      if (result == CPM_NoError)
        return status;  // доставка -> байт статуса
      if (result == CPM_Processing) {
        c = ctx->proto.cancelRequest(CMD_ADD_NODE, Node);
        if (c != 0)
          return c;
        return CPM_Wait;  // отмена успешна -> 40
      }
      if (result != CPM_Wait)
        return result;
      if (!BlockMode)
        return CPM_Wait;
      Sys::MsSleep(1);
    }
  }

  params[0] = AddMode;
  put_le16(params, 1, DelayTime);
  put_le16(params, 3, ResTimeout);
  {
    uint8_t tx[16];
    uint16_t n;
    n = buildFrame(tx, CMD_ADD_NODE, Node, 1, params, 5);
    markPending(rec);
    result = ctx->com.write(n, tx);
    if (result != 0)
      return result;
    c = ctx->proto.cancelRequest(CMD_ADD_NODE, Node);
    if (c != 0)
      return c;
    if (!BlockMode)
      return CPM_Processing;  // 41
  }
  for (;;) {
    result = ctx->proto.checkResponse(CMD_ADD_NODE, Node, &status, &rlen, rdata);
    if (result == CPM_NoError) {
      if (status != DEV_PROCESSING)
        return status;
    } else if (result == CPM_Processing) {
      c = ctx->proto.cancelRequest(CMD_ADD_NODE, Node);
      if (c != 0)
        return c;
      Sys::MsSleep(1);
      continue;
    } else if (result != CPM_Wait) {
      return result;
    }
    Sys::MsSleep(1);
  }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemoveNode
// При успешном ответе очищает все записи узла в g_pdo.
//*****************************************************************************
static uint16_t RemoveNodeImpl(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t BlockMode,
                               uint8_t cmd) {
  (void)ComPort;  // порт проверен вызывающим экспортом
  uint8_t node, status, data[1100];
  uint32_t len;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(cmd, Node, 1, NULL, 0, ctx->proto.req.pdo(cmd, Node), BlockMode,
                              false, data, &len, &status);
  if (result == 0) {  // доставка: очистить записи узла и
    ClearNodeRecords(ctx, Node);
    return status;  // вернуть байт статуса (0x180004a17 / 0x180004b37)
  }
  return result;
}

uint16_t CALLBACK I7565CPM_RemoveNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                      uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveNodeImpl(ctx, ComPort, Node, BlockMode, CMD_REMOVE_NODE);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemoveAndResetNode
//*****************************************************************************
uint16_t CALLBACK I7565CPM_RemoveAndResetNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                              uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveNodeImpl(ctx, ComPort, Node, BlockMode, CMD_REMOVE_RESET_NODE);
}

//*****************************************************************************
// Driver Version: 2.03  Function: I7565CPM_DelayAndResponseTimeout
//*****************************************************************************
uint16_t CALLBACK I7565CPM_DelayAndResponseTimeout(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                                   uint16_t DelayTime, uint16_t ResTimeout,
                                                   uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[4];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, DelayTime);
  put_le16(params, 2, ResTimeout);
  return ctx->proto.cmdVoid(CMD_DELAY_RESP_TIMEOUT, Node, 1, params, 4,
                            ctx->proto.req.pdo(CMD_DELAY_RESP_TIMEOUT, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ScanNode (id записи = 0)
// *NodeList: 16 байт, бит i = узел i+1 присутствует. [оригинал] результат
// ComWrite игнорируется; non-block -> CPM_Processing (41); доставка ->
// байт статуса.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ScanNode(CPM_CTX *ctx, uint8_t ComPort, uint8_t S_Node, uint8_t E_Node,
                                    uint8_t *NodeList, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, tx[8], status;
  uint16_t n, result;
  REQ_REC *rec;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.pdo(CMD_SCAN_NODE, 0);

  if (rec->flag == REC_PENDING) {  // запрос уже в полёте
    result = ctx->proto.waitResponse(CMD_SCAN_NODE, 0, BlockMode, &status, NULL, NodeList);
    if (result != 0)
      return result;
    return status;
  }

  {
    uint8_t params[2];
    params[0] = S_Node;
    params[1] = E_Node;
    n = buildFrame(tx, CMD_SCAN_NODE, 0, 0, params, 2);
  }
  result = ctx->proto.sendMarked(tx, n, CMD_SCAN_NODE, 0, rec, true);
  if (result != 0)
    return result;
  if (!BlockMode)
    return CPM_Processing;  // [оригинал] 41
  result = ctx->proto.waitResponse(CMD_SCAN_NODE, 0, BlockMode, &status, NULL, NodeList);
  if (result != 0)
    return result;
  return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetNodeList (id записи = 0)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetNodeList(CPM_CTX *ctx, uint8_t ComPort, uint8_t *NodeList,
                                       uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, tx[8], status;
  uint16_t n, result;
  REQ_REC *rec;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.pdo(CMD_GET_NODE_LIST, 0);

  if (rec->flag == REC_PENDING) {
    result = ctx->proto.waitResponse(CMD_GET_NODE_LIST, 0, BlockMode, &status, NULL, NodeList);
    if (result != 0)
      return result;
    return status;
  }

  n = buildFrame(tx, CMD_GET_NODE_LIST, 0, 0, NULL, 0);
  result = ctx->proto.sendMarked(tx, n, CMD_GET_NODE_LIST, 0, rec, false);
  if (result != 0)
    return result;
  if (!BlockMode)
    return CPM_Processing;
  result = ctx->proto.waitResponse(CMD_GET_NODE_LIST, 0, BlockMode, &status, NULL, NodeList);
  if (result != 0)
    return result;
  return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTChangeState
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTChangeState(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                          uint8_t State, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[1];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  params[0] = State;
  return ctx->proto.cmdVoid(CMD_NMT_CHANGE_STATE, Node, 1, params, 1,
                            ctx->proto.req.pdo(CMD_NMT_CHANGE_STATE, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTGetState — *State <- data[0]
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTGetState(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *State,
                                       uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(CMD_NMT_GET_STATE, Node, 1, NULL, 0,
                              ctx->proto.req.pdo(CMD_NMT_GET_STATE, Node), BlockMode, false, rdata,
                              &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0)
    *State = rdata[0];
  return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTGuarding
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTGuarding(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                       uint16_t GuardTime, uint8_t LiftTime, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[3];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, GuardTime);
  params[2] = LiftTime;
  return ctx->proto.cmdVoid(CMD_NMT_GUARDING, Node, 1, params, 3,
                            ctx->proto.req.pdo(CMD_NMT_GUARDING, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTHeartbeat
//*****************************************************************************
uint16_t CALLBACK I7565CPM_NMTHeartbeat(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                        uint16_t ProduceTime, uint16_t ConsumeTime,
                                        uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[4];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, ProduceTime);
  put_le16(params, 2, ConsumeTime);
  return ctx->proto.cmdVoid(CMD_NMT_HEARTBEAT, Node, 1, params, 4,
                            ctx->proto.req.pdo(CMD_NMT_HEARTBEAT, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOReadData
// Ответ: [10][node][x][flag][idx_hi][idx_lo][sub][данные]; flag 0x80 = SDO
// abort (тогда *RDLen = 4, *RData = код abort, возврат CPM_Abort (25)).
// Доставка со статусом != 0 возвращает этот статус. Ответы >1024 байт
// принимаются сегментами (см. Protocol::onSdoReadSegment) и читаются через
// I7565CPM_SDOReadFile.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOReadData(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index,
                                       uint8_t SubIndex, uint32_t *RDLen, uint8_t *RData,
                                       uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, params[3], rdata[1100] = {0};  // [оригинал] буфер обнулён
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Index);  // little-endian в команде!
  params[2] = SubIndex;
  result =
      ctx->proto.cmdData(CMD_SDO_READ, Node, 1, params, 3, ctx->proto.req.pdo(CMD_SDO_READ, Node),
                         BlockMode, false, rdata, &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0) {
    if (rdata[0] == 0x80) {  // SDO abort
      *RDLen = 4;
      memcpy(RData, rdata + 4, 4);
      return CPM_Abort;  // [оригинал] 25
    } else {
      *RDLen = rlen;
      if (rlen < REC_BUF_MAX) {
        *RDLen = rlen - 4;
        memcpy(RData, rdata + 4, rlen - 4);
      }
    }
  }
  return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOWriteData
// Запрос: {':',TDLen+7,0x11,Node,LE16(Index),Sub,LE16(TDLen),данные}.
// [оригинал] pre-check (flag==1): доставка -> статус; '(' -> отмена (при её
// неудаче — её код), non-block -> CPM_Wait (40); Wait+non-block -> 40.
// Запись помечается ДО отправки; ComWrite и отмена пробрасываются; non-block
// после отправки -> CPM_Processing (41); разбор при доставке со статусом 0,
// SDO abort -> CPM_Abort (25).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOWriteData(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index,
                                        uint8_t SubIndex, uint32_t TDLen, uint8_t *TData,
                                        uint16_t *RDLen, uint8_t *RData, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100] = {0};  // [оригинал] буфер обнулён (там BYTE rdata[20] = {0})
  uint32_t rlen;
  uint16_t result, c;
  REQ_REC *rec;
  uint8_t *tx;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.pdo(CMD_SDO_WRITE, Node);

  if (rec->flag == REC_PENDING) {  // запрос в полёте (0x18000609d)
    for (;;) {
      result = ctx->proto.checkResponse(CMD_SDO_WRITE, Node, &status, &rlen, rdata);
      if (result == CPM_NoError)
        goto parse;
      if (result == CPM_Processing) {
        c = ctx->proto.cancelRequest(CMD_SDO_WRITE, Node);
        if (c != 0)
          return c;
      } else if (result != CPM_Wait) {
        return result;
      }
      Sys::MsSleep(1);
      if (!BlockMode)
        return CPM_Wait;  // 40
    }
  }

  tx = (uint8_t *)malloc(TDLen + 9);
  if (!tx)
    return CPM_MemAllocErr;
  tx[0] = FRAME_MARK;
  tx[1] = (uint8_t)(TDLen + 7);
  tx[2] = CMD_SDO_WRITE;
  tx[3] = Node;
  put_le16(tx, 4, Index);
  tx[6] = SubIndex;
  put_le16(tx, 7, (uint16_t)TDLen);
  memcpy(tx + 9, TData, TDLen);

  markPending(rec);
  result = ctx->com.write((uint16_t)(TDLen + 9), tx);
  free(tx);
  if (result != 0)
    return result;
  c = ctx->proto.cancelRequest(CMD_SDO_WRITE, Node);
  if (c != 0)
    return c;

  if (!BlockMode)
    return CPM_Processing;  // 41 (0x1800062e1)
  for (;;) {
    result = ctx->proto.checkResponse(CMD_SDO_WRITE, Node, &status, &rlen, rdata);
    if (result == CPM_NoError)
      break;
    if (result == CPM_Processing) {
      c = ctx->proto.cancelRequest(CMD_SDO_WRITE, Node);
      if (c != 0)
        return c;
      Sys::MsSleep(1);
      continue;
    }
    if (result != CPM_Wait)
      return result;
    Sys::MsSleep(1);
  }
parse:
  if (status != 0)
    return status;        // [оригинал] статус устройства
  if (rdata[0] & 0x80) {  // SDO abort -> CPM_Abort (0x1800062ac)
    *RDLen = 4;
    memcpy(RData, rdata + 4, 4);
    return CPM_Abort;
  }
  *RDLen = (uint16_t)(rlen - 4);
  memcpy(RData, rdata + 4, rlen - 4);
  return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOAbortTransmit
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOAbortTransmit(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                            uint16_t Index, uint8_t SubIndex, uint32_t TData,
                                            uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[7];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Index);
  params[2] = SubIndex;
  put_le32(params, 3, TData);
  return ctx->proto.cmdVoid(CMD_SDO_ABORT, Node, 1, params, 7,
                            ctx->proto.req.pdo(CMD_SDO_ABORT, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOWrite
// Запрос: {':',DLen+6,0x30,LE16(Cobid),Offset,DLen,данные,0}
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOWrite(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Offset,
                                    uint8_t DLen, uint8_t *Data, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[260];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  params[0] = Offset;
  params[1] = DLen;
  memcpy(params + 2, Data, DLen);
  params[2 + DLen] = 0;  // завершающий байт 0
  return ctx->proto.cmdVoid(CMD_PDO_WRITE, Cobid, 2, params, (uint16_t)(DLen + 3),
                            ctx->proto.req.sdo(CMD_PDO_WRITE, Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_PDOWrite_Fast
// Порядок байтов как в PDOWrite (свапа Offset/DLen нет), завершающий байт = 1;
// без записи ожидания и отмены, после записи Sleep(1); ошибка записи
// пробрасывается (39/38).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOWrite_Fast(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid,
                                         uint8_t Offset, uint8_t DLen, uint8_t *Data) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, tx[264];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  tx[0] = FRAME_MARK;
  tx[1] = (uint8_t)(DLen + 6);
  tx[2] = CMD_PDO_WRITE;
  put_le16(tx, 3, Cobid);
  tx[5] = Offset;  // порядок как в PDOWrite (свапа нет)
  tx[6] = DLen;
  memcpy(tx + 7, Data, DLen);
  tx[7 + DLen] = 1;
  result = ctx->com.write((uint16_t)(DLen + 8), tx);
  if (result != 0)
    return result;  // [оригинал 0x180006866] 39/38
  Sys::MsSleep(1);
  return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDORemote — данные -> RData
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDORemote(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t *DLen,
                                     uint8_t *RData, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, params[1], rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  params[0] = 0;
  result = ctx->proto.cmdData(CMD_PDO_REMOTE, Cobid, 2, params, 1,
                              ctx->proto.req.sdo(CMD_PDO_REMOTE, Cobid), BlockMode, false, rdata,
                              &rlen, &status);
  if (result == 0 && status != 0) {
    *DLen = (uint8_t)rlen;  // [оригинал] длина доставки — даже у кадра-статуса (0)
    return status;  // [оригинал] статус устройства
  }
  if (result == 0) {
    *DLen = (uint8_t)rlen;
    memcpy(RData, rdata, rlen);
  }
  return result;
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_PDORemote_Fast
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDORemote_Fast(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, tx[6];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  tx[0] = FRAME_MARK;
  tx[1] = 4;
  tx[2] = CMD_PDO_REMOTE;
  put_le16(tx, 3, Cobid);
  tx[5] = 1;
  result = ctx->com.write(6, tx);
  if (result != 0)
    return result;  // [оригинал 0x180006b74] 39/38
  Sys::MsSleep(1);
  return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_SetPDORemotePolling
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetPDORemotePolling(CPM_CTX *ctx, uint8_t ComPort, uint8_t PDOCnt,
                                               uint16_t *Cobid, uint16_t PollingTime,
                                               uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[516];
  uint16_t i, result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  params[0] = PDOCnt;
  for (i = 0; i < PDOCnt; i++)
    put_le16(params, 1 + i * 2, Cobid[i]);
  put_le16(params, 1 + PDOCnt * 2, PollingTime);
  return ctx->proto.cmdVoid(CMD_SET_PDO_POLLING, 0, 0, params, (uint16_t)(PDOCnt * 2 + 3),
                            ctx->proto.req.pdo(CMD_SET_PDO_POLLING, 0), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetPDOLastData
// Ответ: [флаг (0xFF = нет данных)][данные PDO]. [оригинал] доставка со
// статусом != 0 возвращает статус; флаг 0xFF при статусе 0 -> CPM_DataEmpty.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetPDOLastData(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid,
                                          uint8_t *IsNew, uint8_t *DLen, uint8_t *RData,
                                          uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(CMD_GET_PDO_LAST_DATA, Cobid, 2, NULL, 0,
                              ctx->proto.req.sdo(CMD_GET_PDO_LAST_DATA, Cobid), BlockMode, false,
                              rdata, &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0) {
    if (rdata[0] == 0xFF)
      return CPM_DataEmpty;  // [оригинал] 15
    *IsNew = rdata[0];
    *DLen = (uint8_t)(rlen - 1);
    memcpy(RData, rdata + 1, rlen - 1);
  }
  return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_GetMultiPDOData
// Ответ: [n][IsNew[n]][DLen[n]][данные...]
// [protocol.md §8 п.2] LEN-байт кадра считается из исходного PDOCnt, а
// копируются только min(PDOCnt,25) COB-ID.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetMultiPDOData(CPM_CTX *ctx, uint8_t ComPort, uint8_t PDOCnt,
                                           uint16_t *Cobid, uint8_t *IsNew, uint8_t *DLen,
                                           uint8_t *Data, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, tx[64], buf[512] = {0};  // [оригинал] буфер обнулён
  uint8_t n = PDOCnt;
  uint32_t rlen;
  uint16_t i, result, c;
  REQ_REC *rec;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.pdo(CMD_GET_MULTI_PDO, 0);

  if (rec->flag == REC_PENDING) {
    result = ctx->proto.waitResponse(CMD_GET_MULTI_PDO, 0, BlockMode, &status, &rlen, buf);
    if (result == 0 && status != 0)
      return status;  // [оригинал] статус устройства
    if (result == 0 && status == 0) {
      memcpy(IsNew, buf + 1, buf[0]);
      memcpy(DLen, buf + 1 + buf[0], buf[0]);
      memcpy(Data, buf + 1 + buf[0] * 2, rlen - buf[0] * 2 - 1);
    }
    return result;
  }

  tx[0] = FRAME_MARK;
  tx[1] = (uint8_t)(2 * (PDOCnt + 1));  // [protocol.md §8 п.2] до clamp
  tx[2] = CMD_GET_MULTI_PDO;
  if (n > 0x19)
    n = 0x19;  // максимум 25 PDO
  tx[3] = n;
  for (i = 0; i < n; i++)
    put_le16(tx, 4 + i * 2, Cobid[i]);
  markPending(rec);
  result = ctx->com.write((uint16_t)(2 * (n + 2)), tx);
  if (result != 0)
    return result;
  c = ctx->proto.cancelRequest(CMD_GET_MULTI_PDO, 0);
  if (c != 0)
    return c;
  if (!BlockMode)
    return CPM_Processing;  // [оригинал] 41

  for (;;) {
    result = ctx->proto.checkResponse(CMD_GET_MULTI_PDO, 0, &status, &rlen, buf);
    if (result == CPM_NoError)
      break;
    if (result == CPM_Processing) {
      c = ctx->proto.cancelRequest(CMD_GET_MULTI_PDO, 0);
      if (c != 0)
        return c;
      Sys::MsSleep(1);
      continue;
    }
    if (result != CPM_Wait)
      return result;
    Sys::MsSleep(1);
  }
  if (status != 0)
    return status;  // [оригинал] статус устройства
  if (status == 0) {
    memcpy(IsNew, buf + 1, n);
    memcpy(DLen, buf + 1 + n, n);
    memcpy(Data, buf + 1 + n * 2, rlen - n * 2 - 1);
  }
  return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetRxPDOID / GetTxPDOID
// *PDO_Cnt = длина/2 (число WORD), Id_List <- данные как есть — разбор при
// доставке при любом статусе: у кадра-статуса len = 0, поэтому *PDO_Cnt = 0,
// а возвращается байт статуса устройства [оригинал 0x1800075a9].
//*****************************************************************************
static uint16_t GetPdoIdList(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t cmd,
                             uint8_t *PDO_Cnt, uint16_t *Id_List, uint8_t BlockMode) {
  (void)ComPort;  // порт проверен вызывающим экспортом
  uint8_t node, status, data[1100] = {0};  // [оригинал] буфер обнулён (BYTE data[512] = {0})
  uint32_t len;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(cmd, Node, 1, NULL, 0, ctx->proto.req.pdo(cmd, Node), BlockMode,
                              false, data, &len, &status);
  if (result == 0) {
    *PDO_Cnt = (uint8_t)(len >> 1);
    memcpy(Id_List, data, len);
    return status;
  }
  return result;
}

uint16_t CALLBACK I7565CPM_GetRxPDOID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *PDO_Cnt,
                                      uint16_t *Id_List, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return GetPdoIdList(ctx, ComPort, Node, CMD_GET_RX_PDO_ID, PDO_Cnt, Id_List, BlockMode);
}

uint16_t CALLBACK I7565CPM_GetTxPDOID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *PDO_Cnt,
                                      uint16_t *Id_List, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return GetPdoIdList(ctx, ComPort, Node, CMD_GET_TX_PDO_ID, PDO_Cnt, Id_List, BlockMode);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InstallPDO
//*****************************************************************************
uint16_t CALLBACK I7565CPM_InstallPDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                      uint8_t RxTx, uint16_t PDO_No, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[6];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  params[2] = RxTx;
  put_le16(params, 3, PDO_No);
  return ctx->proto.cmdVoid(CMD_INSTALL_PDO, Node, 1, params, 5,
                            ctx->proto.req.pdo(CMD_INSTALL_PDO, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_DynamicPDO
// TX: {':',10,0x33,Node,LE16(Cobid),RxTx,Entry,LE32(EntryData)} — в кадре
// идёт ПАРАМЕТР Node, запись ожидания и отмена — по Cobid.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_DynamicPDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                      uint8_t RxTx, uint8_t Entry, uint32_t EntryData,
                                      uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, params[8], tx[12];
  uint16_t n, result, c;
  REQ_REC *rec;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.sdo(CMD_DYNAMIC_PDO, Cobid);

  if (rec->flag == REC_PENDING) {  // запрос уже в полёте
    result = ctx->proto.waitResponse(CMD_DYNAMIC_PDO, Cobid, BlockMode, &status, NULL, NULL);
    if (result != 0)
      return result;
    return status;
  }

  put_le16(params, 0, Cobid);
  params[2] = RxTx;
  params[3] = Entry;
  put_le32(params, 4, EntryData);
  n = buildFrame(tx, CMD_DYNAMIC_PDO, Node, 1, params, 8);
  markPending(rec);
  result = ctx->com.write(n, tx);
  if (result != 0)
    return result;
  c = ctx->proto.cancelRequest(CMD_DYNAMIC_PDO, Cobid);
  if (c != 0)
    return c;
  if (!BlockMode)
    return CPM_Processing;
  result = ctx->proto.waitResponse(CMD_DYNAMIC_PDO, Cobid, BlockMode, &status, NULL, NULL);
  if (result != 0)
    return result;
  return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemovePDO
//*****************************************************************************
uint16_t CALLBACK I7565CPM_RemovePDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                     uint8_t Entry, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[3];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  params[2] = Entry;
  return ctx->proto.cmdVoid(CMD_REMOVE_PDO, Node, 1, params, 3,
                            ctx->proto.req.pdo(CMD_REMOVE_PDO, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangePDOID
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ChangePDOID(CPM_CTX *ctx, uint8_t ComPort, uint16_t Old_Cobid,
                                       uint16_t New_Cobid, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[4];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Old_Cobid);
  put_le16(params, 2, New_Cobid);
  // TX без id-байта: {':',5,0x32,LE16(Old),LE16(New)}; запись — по New
  return ctx->proto.cmdVoid(CMD_CHANGE_PDO_ID, New_Cobid, 0, params, 4,
                            ctx->proto.req.sdo(CMD_CHANGE_PDO_ID, New_Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetPDOMapInfo
// Ответ: [LE16(PDONo)][RxTx][TxType][LE16(EventTimer)][EntryCnt][map×LE32].
// Запись одна (mark и wait по одному COB-ID); [оригинал] non-block после
// отправки -> CPM_Processing (41), доставка со статусом != 0 -> статус.
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetPDOMapInfo(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid,
                                         uint16_t *PDONo, uint8_t *RxTx, uint8_t *Tx_Type,
                                         uint16_t *Event_Timer, uint8_t *Entry_Cnt,
                                         uint32_t *Map_Data, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, tx[5], rdata[1100] = {0};  // [оригинал] буфер обнулён (512 Б)
  uint32_t rlen;
  uint16_t result, c;
  REQ_REC *rec;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  rec = ctx->proto.req.sdo(CMD_GET_PDO_MAP_INFO, Cobid);

  if (rec->flag == REC_PENDING) {
    result = ctx->proto.waitResponse(CMD_GET_PDO_MAP_INFO, Cobid, BlockMode, &status, &rlen, rdata);
    if (result == 0 && status != 0)
      return status;
    if (result == 0 && status == 0)
      goto parse;
    return result;
  }

  tx[0] = FRAME_MARK;
  tx[1] = 3;
  tx[2] = CMD_GET_PDO_MAP_INFO;
  put_le16(tx, 3, Cobid);
  markPending(rec);
  result = ctx->com.write(5, tx);
  if (result != 0)
    return result;
  c = ctx->proto.cancelRequest(CMD_GET_PDO_MAP_INFO, Cobid);
  if (c != 0)
    return c;
  if (!BlockMode)
    return CPM_Processing;  // [оригинал] 41
  result = ctx->proto.waitResponse(CMD_GET_PDO_MAP_INFO, Cobid, BlockMode, &status, &rlen, rdata);
  if (result != 0)
    return result;
  if (status != 0)
    return status;
parse:
  *PDONo = get_le16(rdata, 0);
  *RxTx = rdata[2];
  *Tx_Type = rdata[3];
  *Event_Timer = get_le16(rdata, 4);
  *Entry_Cnt = rdata[6];
  memcpy(Map_Data, rdata + 7, *Entry_Cnt * 4);
  return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InstallPDO_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_InstallPDO_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                           uint16_t Cobid, uint8_t RxTx, uint16_t PDO_No,
                                           uint8_t Tx_Type, uint16_t Event_Timer, uint8_t EntryUse,
                                           uint32_t *EntryData, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[1032];
  uint16_t i, result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  params[2] = RxTx;
  put_le16(params, 3, PDO_No);
  params[5] = Tx_Type;
  put_le16(params, 6, Event_Timer);
  params[8] = EntryUse;
  for (i = 0; i < EntryUse; i++)
    put_le32(params, 9 + i * 4, EntryData[i]);
  return ctx->proto.cmdVoid(CMD_INSTALL_PDO_LIST, Node, 1, params, (uint16_t)(9 + EntryUse * 4),
                            ctx->proto.req.pdo(CMD_INSTALL_PDO_LIST, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemovePDO_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_RemovePDO_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node,
                                          uint16_t Cobid, uint8_t Entry, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[3];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  params[2] = Entry;
  return ctx->proto.cmdVoid(CMD_REMOVE_PDO_LIST, Node, 1, params, 3,
                            ctx->proto.req.pdo(CMD_REMOVE_PDO_LIST, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOUseEntry
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOUseEntry(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Entry,
                                       uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[2];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  params[0] = Entry;  // TX: {':',4,0x34,LE16(Cobid),Entry}
  return ctx->proto.cmdVoid(CMD_PDO_USE_ENTRY, Cobid, 2, params, 1,
                            ctx->proto.req.sdo(CMD_PDO_USE_ENTRY, Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOTxType
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOTxType(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid, uint8_t Tx_Type,
                                     uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[2];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  params[0] = Tx_Type;  // TX: {':',4,0x35,LE16(Cobid),TxType}
  return ctx->proto.cmdVoid(CMD_PDO_TX_TYPE, Cobid, 2, params, 1,
                            ctx->proto.req.sdo(CMD_PDO_TX_TYPE, Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOEventTimer
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOEventTimer(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid,
                                         uint16_t Timer, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[3];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Timer);  // TX: {':',5,0x36,LE16(Cobid),LE16(Timer)}
  return ctx->proto.cmdVoid(CMD_PDO_EVENT_TIMER, Cobid, 2, params, 2,
                            ctx->proto.req.sdo(CMD_PDO_EVENT_TIMER, Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.03  Function: I7565CPM_PDOInhibitTime
//*****************************************************************************
uint16_t CALLBACK I7565CPM_PDOInhibitTime(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid,
                                          uint16_t Time, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[3];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Time);  // TX: {':',5,0x3A,LE16(Cobid),LE16(Time)}
  return ctx->proto.cmdVoid(CMD_PDO_INHIBIT_TIME, Cobid, 2, params, 2,
                            ctx->proto.req.sdo(CMD_PDO_INHIBIT_TIME, Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangeSYNCID
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ChangeSYNCID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                        uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[2];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  return ctx->proto.cmdVoid(CMD_CHANGE_SYNC_ID, Node, 1, params, 2,
                            ctx->proto.req.pdo(CMD_CHANGE_SYNC_ID, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetSYNC_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetSYNC_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                        uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[2];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  return ctx->proto.cmdVoid(CMD_SET_SYNC_LIST, Node, 1, params, 2,
                            ctx->proto.req.pdo(CMD_SET_SYNC_LIST, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetSYNCID — *Cobid <- LE16(data)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetSYNCID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t *Cobid,
                                     uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(CMD_GET_SYNC_ID, Node, 1, NULL, 0,
                              ctx->proto.req.pdo(CMD_GET_SYNC_ID, Node), BlockMode, false, rdata,
                              &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0)
    *Cobid = get_le16(rdata, 0);
  return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SendSYNCMsg
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SendSYNCMsg(CPM_CTX *ctx, uint8_t ComPort, uint16_t Cobid,
                                       uint16_t Timer, uint32_t Times, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[8];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  put_le16(params, 2, Timer);
  put_le32(params, 4, Times);
  return ctx->proto.cmdVoid(CMD_SEND_SYNC_MSG, Cobid, 0, params, 8,
                            ctx->proto.req.sdo(CMD_SEND_SYNC_MSG, Cobid), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetCyclicSYNCInfo
// Ответ: 5 записей {LE16(Cobid), LE16(Timer), LE32(Times)}; разбор при
// доставке при любом статусе: всегда 5 записей, у кадра-статуса — нули
// (буфер обнулён, в оригинале BYTE rdata[100] = {0}), возвращается байт
// статуса устройства [оригинал 0x180009d26].
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetCyclicSYNCInfo(CPM_CTX *ctx, uint8_t ComPort, uint16_t *Cobid,
                                             uint16_t *Timer, uint32_t *Times, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100] = {0};
  uint32_t rlen;
  uint16_t i, result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(CMD_GET_CYCLIC_SYNC, 0, 0, NULL, 0,
                              ctx->proto.req.pdo(CMD_GET_CYCLIC_SYNC, 0), BlockMode, false, rdata,
                              &rlen, &status);
  if (result == 0) {
    for (i = 0; i < 5; i++) {
      Cobid[i] = get_le16(rdata, i * 8 + 0);
      Timer[i] = get_le16(rdata, i * 8 + 2);
      Times[i] = get_le32(rdata, i * 8 + 4);
    }
    return status;
  }
  return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangeEMCYID
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ChangeEMCYID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                        uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[2];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  return ctx->proto.cmdVoid(CMD_CHANGE_EMCY_ID, Node, 1, params, 2,
                            ctx->proto.req.pdo(CMD_CHANGE_EMCY_ID, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetEMCY_List
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SetEMCY_List(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Cobid,
                                        uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, params[2];
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  put_le16(params, 0, Cobid);
  return ctx->proto.cmdVoid(CMD_SET_EMCY_LIST, Node, 1, params, 2,
                            ctx->proto.req.pdo(CMD_SET_EMCY_LIST, Node), BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetEMCYID — *Cobid <- LE16(data)
//*****************************************************************************
uint16_t CALLBACK I7565CPM_GetEMCYID(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t *Cobid,
                                     uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100];
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(CMD_GET_EMCY_ID, Node, 1, NULL, 0,
                              ctx->proto.req.pdo(CMD_GET_EMCY_ID, Node), BlockMode, false, rdata,
                              &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && status == 0)
    *Cobid = get_le16(rdata, 0);
  return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_ReadLastEMCY
// Ответ: [IsNew][EMCY 8 байт]; IsNew == 0xFF — данных нет -> CPM_DataEmpty (15).
// При установленном EMCY ISR *IsNew принудительно = 0 (поведение оригинала
// FUN_18000A560).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_ReadLastEMCY(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint8_t *IsNew,
                                        uint8_t *RData, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, status, rdata[1100] = {0};  // [оригинал] буфер обнулён (BYTE rdata[10] = {0})
  uint32_t rlen;
  uint16_t result;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  result = ctx->proto.cmdData(CMD_READ_LAST_EMCY, Node, 1, NULL, 0,
                              ctx->proto.req.pdo(CMD_READ_LAST_EMCY, Node), BlockMode, false, rdata,
                              &rlen, &status);
  if (result == 0 && status != 0)
    return status;  // [оригинал] статус устройства
  if (result == 0 && rdata[0] == 0xFF)
    return CPM_DataEmpty;  // [оригинал 0x18000a7fc] EMCY нет — 15
  if (result == 0) {
    *IsNew = rdata[0];
    if (ctx->proto.hub.isr[ISR_EMCY] != NULL)
      *IsNew = 0;
    memcpy(RData, rdata + 1, rlen - 1);
  }
  return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_EDS_Load — см. §5
//*****************************************************************************

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOReadFile
// Читает данные сегментированного SDO-чтения из временного файла
// "%d_%d_%04X_%02X.seg" (slot, Node, Index, SubIndex) в текущем каталоге.
// Чтение ещё идёт -> CPM_Wait (40); файла нет -> CPM_DataEmpty (15);
// Start >= размер файла -> CPM_SegLenErr (22).
//*****************************************************************************
uint16_t CALLBACK I7565CPM_SDOReadFile(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, uint16_t Index,
                                       uint8_t SubIndex, uint32_t Start, uint32_t Len,
                                       uint32_t *RDLen, uint8_t *RData) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t slot = 0;
  char name[0x32];
  FILE *f;
  long flen;

  if (CheckMaster(ctx, NULL) != 0)
    return CPM_MasterNotInit;

  if (ctx->proto.req.pdo(CMD_SDO_READ, Node)->flag == REC_PENDING)
    return CPM_Wait;  // 40 — чтение ещё идёт (0x1800017b3)

  sprintf(name, "%d_%d_%04X_%02X.seg", slot, Node, Index, SubIndex);  // слот, не порт (0x1800017d1)
  f = fopen(name, "rb");
  if (!f)
    return CPM_DataEmpty;
  fseek(f, 0, SEEK_END);
  flen = ftell(f);
  if (Start >= (uint32_t)flen) {
    fclose(f);
    return CPM_SegLenErr;  // 22 (0x180001839)
  }
  if ((uint32_t)flen < Start + Len)
    *RDLen = (uint32_t)flen - Start;
  else
    *RDLen = Len;
  fseek(f, (long)Start, SEEK_SET);
  fread(RData, 1, *RDLen, f);
  fclose(f);
  return CPM_NoError;
}

//=========================================================================//
// §4. ISR И ОЧЕРЕДИ СОБЫТИЙ                                                //
//=========================================================================//

// Установка/снятие ISR. Slave-ISR (SDO/PDO) требуют Node != 0 (slave-режим).

static uint16_t InstallIsr(CPM_CTX *ctx, int group, CPM_ISR fn, int slaveOnly) {
  if (CheckMaster(ctx, NULL) != 0)
    return CPM_MasterNotInit;
  if (ctx->proto.hub.isr[group] != NULL)
    return CPM_NoError;  // слот занят — 0 без проверки Node (0x180001abd)
  if (slaveOnly && ctx->proto.nodeId == 0)
    return CPM_NodeErr;
  ctx->proto.hub.isr[group] = fn;
  return CPM_NoError;
}

static uint16_t RemoveIsr(CPM_CTX *ctx, int group, int slaveOnly) {
  if (CheckMaster(ctx, NULL) != 0)
    return CPM_MasterNotInit;
  if (slaveOnly && ctx->proto.nodeId == 0)
    return CPM_NodeErr;
  ctx->proto.hub.isr[group] = NULL;
  return CPM_NoError;
}

uint16_t CALLBACK I7565CPM_InstallBootUpISR(CPM_CTX *ctx, uint8_t ComPort, void (*BOOTISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_BOOTUP, BOOTISR, 0);
}
uint16_t CALLBACK I7565CPM_RemoveBootUpISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_BOOTUP, 0);
}
uint16_t CALLBACK I7565CPM_InstallEMCYISR(CPM_CTX *ctx, uint8_t ComPort, void (*EMCYISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_EMCY, EMCYISR, 0);
}
uint16_t CALLBACK I7565CPM_RemoveEMCYISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_EMCY, 0);
}
uint16_t CALLBACK I7565CPM_InstallNMTErrISR(CPM_CTX *ctx, uint8_t ComPort, void (*NMTERRISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_NMTERR, NMTERRISR, 0);
}
uint16_t CALLBACK I7565CPM_RemoveNMTErrISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_NMTERR, 0);
}
uint16_t CALLBACK I7565CPM_InstallReadSDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*RSDOISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_READSDO, RSDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveReadSDOISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_READSDO, 1);
}
uint16_t CALLBACK I7565CPM_InstallWriteSDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*WSDOISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_WRITESDO, WSDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveWriteSDOISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_WRITESDO, 1);
}
uint16_t CALLBACK I7565CPM_InstallRxPDOISR(CPM_CTX *ctx, uint8_t ComPort, void (*RXPDOISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_RXPDO, RXPDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveRxPDOISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_RXPDO, 1);
}
uint16_t CALLBACK I7565CPM_InstallRemotePDOISR(CPM_CTX *ctx, uint8_t ComPort,
                                               void (*REMOTEPDOISR)()) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return InstallIsr(ctx, ISR_REMOTEPDO, REMOTEPDOISR, 1);
}
uint16_t CALLBACK I7565CPM_RemoveRemotePDOISR(CPM_CTX *ctx, uint8_t ComPort) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  return RemoveIsr(ctx, ISR_REMOTEPDO, 1);
}

// События (чтение очередей). При отсутствии данных — CPM_DataEmpty (15).
// Элемент снимается с tail ещё до поиска порта (как в оригинале).

static uint16_t PopEventPort(CPM_CTX *ctx, uint8_t *ComPort) {
  // [рефакторинг] в оригинале запись события несла слот, и PORT_TABLE
  // сканировалась по нему (если порт того слота уже закрыт — CPM_DataEmpty).
  // У контекста одна очередь и один порт: событие всегда принадлежит
  // текущей привязке, возвращаем portNo напрямую.
  *ComPort = ctx->com.port();
  return CPM_NoError;
}

uint16_t CALLBACK I7565CPM_GetBootUpNodeAfterAdd(CPM_CTX *ctx, uint8_t *ComPort, uint8_t *Node) {
  if (!ctx->proto.hub.qBoot.isEmpty()) {
    QBOOT e = ctx->proto.hub.qBoot.pop();
    *Node = e.node;
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetEMCYData(CPM_CTX *ctx, uint8_t *ComPort, uint8_t *Node,
                                       uint8_t *Data) {
  // [особенность оригинала] EventHub::fire копирует 9 байт кадра «как есть»,
  // а геттер трактует b[0] как узел и b[1..8] как данные — реальный
  // порядок полей в кадре: [узел][8 байт EMCY].
  if (!ctx->proto.hub.qEmcy.isEmpty()) {
    QEMCY e = ctx->proto.hub.qEmcy.pop();
    *Node = e.b[0];
    memcpy(Data, &e.b[1], 8);
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetNMTError(CPM_CTX *ctx, uint8_t *ComPort, uint8_t *Node,
                                       uint8_t *NMTErrMode) {
  if (!ctx->proto.hub.qNmt.isEmpty()) {
    QNMT e = ctx->proto.hub.qNmt.pop();
    *Node = e.node;
    *NMTErrMode = e.mode;
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterReadSDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *Index,
                                                 uint8_t *SubIndex) {
  if (!ctx->proto.hub.qRsdo.isEmpty()) {
    QRSDO e = ctx->proto.hub.qRsdo.pop();
    *Index = e.index;
    *SubIndex = e.sub;
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterWriteSDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *Index,
                                                  uint8_t *SubIndex, uint8_t *WLen,
                                                  uint8_t *WData) {
  // [особенность оригинала] геттер читает индекс/сабиндекс со смещения 1:
  // d[0] пропускается, idx = d[1..2], sub = d[3], данные = d[4..]
  if (!ctx->proto.hub.qWsdo.isEmpty()) {
    QWSDO e = ctx->proto.hub.qWsdo.pop();
    *WLen = (uint8_t)(e.len - 4);
    *Index = get_le16(e.d, 1);
    *SubIndex = e.d[3];
    memcpy(WData, e.d + 4, *WLen);
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterRemotePDOEvent(CPM_CTX *ctx, uint8_t *ComPort,
                                                   uint16_t *CobId) {
  if (!ctx->proto.hub.qRpdo.isEmpty()) {
    QRPDO e = ctx->proto.hub.qRpdo.pop();
    *CobId = e.cobid;
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

uint16_t CALLBACK I7565CPM_GetMasterRxPDOEvent(CPM_CTX *ctx, uint8_t *ComPort, uint16_t *CobId,
                                               uint8_t *WLen, uint8_t *WData) {
  if (!ctx->proto.hub.qXpdo.isEmpty()) {
    QXPDO e = ctx->proto.hub.qXpdo.pop();
    *CobId = e.cobid;
    *WLen = e.len;
    memcpy(WData, e.d, *WLen);
    return PopEventPort(ctx, ComPort);
  }
  return CPM_DataEmpty;
}

//*****************************************************************************
// Ответы slave-режима мастера (Node > 0). Дождаться подтверждения устройства
// через записи событий 0x41/0x42.
//*****************************************************************************

uint16_t CALLBACK I7565CPM_ResponseMasterSDO(CPM_CTX *ctx, uint8_t ComPort, uint8_t ResType,
                                             uint16_t Index, uint8_t SubIndex, uint8_t Len,
                                             uint8_t *Data) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, tx[11];
  EVT_REC *evt;
  uint16_t result, c;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;
  if (ResType == 0 && (Len < 1 || Len > 4))
    return CPM_DataLenErr;  // [оригинал] 36

  tx[0] = FRAME_MARK;
  tx[1] = 9;
  tx[2] = CMD_RESP_MASTER_SDO;
  if (ResType == 0)
    tx[3] = (uint8_t)(0x43 | ((4 - Len) << 2));  // Len 1..4 => 0x4F/0x4B/0x47/0x43
  else
    tx[3] = 0x60;  // write-response
  put_le16(tx, 4, Index);
  tx[6] = SubIndex;
  memcpy(tx + 7, Data, Len);

  evt = &ctx->proto.hub.evt[1];  // запись события 0x41
  evt->flag = REC_PENDING;
  evt->t0 = Sys::TickMs();
  result = ctx->com.write(11, tx);
  if (result != 0)
    return result;
  c = ctx->proto.cancelRequest(CMD_RESP_MASTER_SDO, 0);
  if (c != 0)
    return c;
  return ctx->proto.waitAck(CMD_RESP_MASTER_SDO);
}

uint16_t CALLBACK I7565CPM_ResponseMasterPDO(CPM_CTX *ctx, uint8_t ComPort, uint16_t CobId,
                                             uint8_t Len, uint8_t *Data) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  uint8_t node, tx[14];
  EVT_REC *evt;
  uint16_t result, c;

  if ((result = CheckMaster(ctx, &node)) != 0)
    return result;

  tx[0] = FRAME_MARK;
  tx[1] = (uint8_t)(Len + 4);
  tx[2] = CMD_RESP_MASTER_PDO;
  put_le16(tx, 3, CobId);
  tx[5] = Len;
  memcpy(tx + 6, Data, Len);

  evt = &ctx->proto.hub.evt[2];  // запись события 0x42
  evt->flag = REC_PENDING;
  evt->t0 = Sys::TickMs();
  result = ctx->com.write((uint16_t)(Len + 6), tx);
  if (result != 0)
    return result;
  c = ctx->proto.cancelRequest(CMD_RESP_MASTER_PDO, 0);
  if (c != 0)
    return c;
  return ctx->proto.waitAck(CMD_RESP_MASTER_PDO);
}

//=========================================================================//
// §5. EDS-КОНФИГУРАТОР                                                     //
//=========================================================================//

// Загружает EDS-файл и в фоне (или в текущем потоке при BlockMode=1)
// настраивает узел: AddNode -> [1005] SYNC -> [1014] EMCY -> RPDO 0x1400+i
// -> TPDO 0x1800+i. Код в g_syncStatus: 0=ok, 0x28=выполняется,
// 0x32=файл не прочитан, 0x33=нет секции [1000].
// BlockMode=0 — как остальные неблокирующие вызовы: запуск потока ->
// CPM_Processing (41), пока выполняется -> CPM_Wait (40), затем итог
// из g_syncStatus (0 либо код ошибки). Утилита CPMUtility опрашивает
// именно эти коды (40/41 -> повтор по таймеру), см. docs/utility_scenarios.md.
uint16_t CALLBACK I7565CPM_EDS_Load(CPM_CTX *ctx, uint8_t ComPort, uint8_t Node, char *FilePath,
                                    uint16_t DelayTime, uint16_t ResTimeout, uint8_t BlockMode) {
  if (!ctx->com.bound(ComPort))
    return CPM_MasterNotInit;
  EDS_PARAM *edsParam;

  if (CheckMaster(ctx, NULL) != 0)
    return CPM_MasterNotInit;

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
      ConfigureFromEDS(ctx, ComPort);
      // [asm 0xba26] block-путь возвращает g_syncStatus после конфигурации
      return ctx->eds.status;
    }
  }
  ctx->eds.killThread();
  return CPM_NoError;
}

// Парсер EDS-файла (EDS_FILE, EdsInit/EdsLoadFile/EdsGetValue/EdsParseValue)
// и состояние асинхронного конфигурирования (EdsRunner) вынесены в Eds.hpp.
//*****************************************************************************

// Установка одного PDO из EDS-секций: параметры связи — [base+i]
// (COB-ID sub1, transmission type sub2, (TPDO) event timer sub5),
// а MAPPING — из ПАРНОЙ секции [base+0x200+i] ([1600+i]/[1A00+i]):
// число записей из её sub0, значения из её sub1..N.
// Возврат: 1 — секции [base+i sub1] нет: список PDO закончился (оригинал
// 0x18000aecc / 0x18000b31e), 0 — PDO установлен либо пропущен.
static int EdsInstallPdo(CPM_CTX *ctx, uint8_t port, uint8_t node, uint16_t baseIdx, uint16_t pdoNo,
                         uint8_t rxTx, EDS_FILE *eds) {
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
  if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 ||
      EdsParseValue(eds, valueBuf, &cnt) != 0 || cnt == 0 || cnt >= 9) {
    I7565CPM_InstallPDO_List(ctx, port, node, (uint16_t)cobid, rxTx, pdoNo, (uint8_t)txType,
                             (uint16_t)evTimer, 0, map, 1);
    return 0;
  }
  for (j = 1; j <= cnt; j++) {
    sprintf(sec, "[%04Xsub%d]", mapIdx, j);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 ||
        EdsParseValue(eds, valueBuf, &map[j - 1]) != 0) {
      I7565CPM_InstallPDO_List(ctx, port, node, (uint16_t)cobid, rxTx, pdoNo, (uint8_t)txType,
                               (uint16_t)evTimer, (uint8_t)(j - 1), map, 1);
      return 0;
    }
  }
  I7565CPM_InstallPDO_List(ctx, port, node, (uint16_t)cobid, rxTx, pdoNo, (uint8_t)txType,
                           (uint16_t)evTimer, (uint8_t)cnt, map, 1);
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
static uint16_t ConfigureFromEDS(CPM_CTX *ctx, uint8_t port) {
  EDS_PARAM *edsParam = &ctx->eds.param;
  EDS_FILE eds;
  char valueBuf[100] = {0};  // [оригинал] обнулённый буфер 100 Б
  uint16_t i;
  uint16_t result;

  memset(&eds, 0, sizeof(eds));
  eds.nodeId = edsParam->node;
  EdsInit(&eds, edsParam->path);
  EdsLoadFile(&eds);
  if (eds.size == 0 || eds.data == NULL) {
    ctx->eds.status = 0x32;
    return 0x32;
  }

  result = I7565CPM_AddNode(ctx, port, edsParam->node, 2, edsParam->delay, edsParam->timeout, 1);
  if (result != 0) {
    ctx->eds.status = (uint16_t)result;
    return result;
  }

  if (ctx->eds.thread.stopRequested()) {
    free(eds.data);
    return 0;
  }

  if (EdsGetValue(&eds, "[1000]", "DefaultValue", valueBuf) == 0) {
    ctx->eds.status = 0x33;
    return 0x33;
  }

  I7565CPM_NMTChangeState(ctx, port, edsParam->node, 1, 1);  // запустить узел

  // [1005] SYNC COB-ID — обязательна; значение не разобрано -> 0x33, стоп
  if (ctx->eds.thread.stopRequested()) {
    free(eds.data);
    return 0;
  }
  if (EdsGetValue(&eds, "[1005]", "DefaultValue", valueBuf) != 0) {
    uint32_t val = 0;
    if (EdsParseValue(&eds, valueBuf, &val) != 0) {
      ctx->eds.status = 0x33;
      return 0x33;
    }  // 0x18000ad73
    result = I7565CPM_SetSYNC_List(ctx, port, edsParam->node, (uint16_t)val, 1);
    if (result != 0) {
      ctx->eds.status = result;
      return result;
    }
  }

  // [1014] EMCY COB-ID — необязательна, значение 1..0x7FF
  if (ctx->eds.thread.stopRequested()) {
    free(eds.data);
    return 0;
  }
  if (EdsGetValue(&eds, "[1014]", "DefaultValue", valueBuf) != 0) {
    uint32_t val = 0;
    if (EdsParseValue(&eds, valueBuf, &val) != 0) {
      ctx->eds.status = 0x33;
      return 0x33;
    }  // 0x18000add9
    if (val <= 0x7FF && val != 0) {
      result = I7565CPM_SetEMCY_List(ctx, port, edsParam->node, (uint16_t)val, 1);
      if (result != 0) {
        ctx->eds.status = result;
        return result;
      }
    }
  }

  for (i = 0; i < 0x200; i++) {  // RPDO: [1400+i]; первая отсутствующая [sub1] — конец списка
    if (ctx->eds.thread.stopRequested()) {
      free(eds.data);
      return 0;
    }
    if (EdsInstallPdo(ctx, port, edsParam->node, 0x1400 + i, (uint16_t)(i + 1), 0, &eds))
      break;
  }
  for (i = 0; i < 0x200; i++) {  // TPDO: [1800+i] — то же
    if (ctx->eds.thread.stopRequested()) {
      free(eds.data);
      return 0;
    }
    if (EdsInstallPdo(ctx, port, edsParam->node, 0x1800 + i, (uint16_t)(i + 1), 1, &eds))
      break;
  }

  free(eds.data);  // (в оригинале утечка — данные не освобождались)
  ctx->eds.status = 0;
  return CPM_NoError;
}

// поток настройки по EDS (оригинал FUN_18000B7A0)
static uint32_t EdsThreadProc(void *param) {
  CPM_CTX *ctx = (CPM_CTX *)param;  // [рефакторинг] контекст вместо &PORT_ENTRY
  ConfigureFromEDS(ctx, ctx->com.port());
  return 0;
}

// §11 (точка входа DLL) переехала в platform/win/WinDll.cpp — протокольное ядро без windows.h.

//*****************************************************************************
// [рефакторинг] Управление контекстами: один контекст = один открытый порт.
//*****************************************************************************

uint16_t CALLBACK I7565CPM_CreateContext(CPM_CTX **Ctx) {
  if (Ctx == NULL)
    return CPM_ComPortErr;  // 3 — неверный аргумент
  *Ctx = CtxCreate();
  return (*Ctx != NULL) ? CPM_NoError : CPM_OpenComErr;  // 2 — не хватило памяти
}

uint16_t CALLBACK I7565CPM_DestroyContext(CPM_CTX *Ctx) {
  CtxDestroy(Ctx);
  return CPM_NoError;
}
