//=========================================================================//
// СЕАНС МАСТЕРА (реализация)                                               //
//=========================================================================//

#include "CpmCtx.hpp"

#include <string.h>  // strncmp (рукопожатие)
#include <memory>    // make_unique
#include "Sys.hpp"   // Sys::MsSleep

// [рефакторинг] Глобальное состояние оригинала (таблица портов PORT_TABLE[256],
// слоты 0..7, общие на все слоты очереди событий) перенесено в per-port
// структуру CPM_CTX: один контекст = один открытый COM-порт со своим полным
// набором состояния. Понятие «слот» исчезло — внутри контекста всегда
// slot = 0.
//
// Инициализацию состояния выполняют конструкторы: nodeId=0xFF и
// funcTimeout=1000 — Protocol, таблицы записей — ReqTable, события и
// очереди — EventHub.
CPM_CTX::CPM_CTX() : com(), proto(com) {
}

CPM_CTX *CPM_CTX::create(void) {
  try {
    std::unique_ptr<CPM_CTX> ctx = std::make_unique<CPM_CTX>();
    return ctx.release();
  }
  catch(...) {
    return NULL;
  }
}

void CPM_CTX::destroy(CPM_CTX *ctx) {
  if (ctx == NULL)
    return;
  if (ctx->com.port() != 0) {  // порт привязан — закрыть
    ctx->proto.stopRx();
    ctx->eds.killThread();
    ctx->com.close();
  }
  delete ctx;  // таблицы освободит ~ReqTable
}

bool CPM_CTX::portBound(void) const {
  return com.port() != 0;
}

bool CPM_CTX::ready(uint8_t *pNode) {
  // [рефакторинг] было: slot >= 8 || nodeId[slot]==0xFF
  if (proto.nodeId() == DEV_EMPTY) {
    if (pNode)
      *pNode = DEV_EMPTY;
    return false;  // CPM_MasterNotInit (7)
  }
  if (pNode)
    *pNode = proto.nodeId();
  return com.port() != 0;
}

uint8_t CPM_CTX::nodeId(void) const {
  return proto.nodeId();
}

uint16_t CPM_CTX::initMaster(uint8_t port, uint8_t node, uint8_t baudRate, uint8_t blockMode) {
  uint8_t tx[8], status;
  uint32_t rlen;
  uint8_t rdata[1100];
  uint16_t result, n;

  if (com.port() != 0) {  // [рефакторинг] порт открыт (оригинал: slot < 8, 8 = закрыт)
    if (proto.nodeId() != DEV_EMPTY)
      return CPM_NoError;  // уже инициализирован — сразу 0 (0x18000bc62)
    // порт открыт, но мастер ещё не инициализирован (предыдущий вызов был
    // non-block либо не дождался ответа): дождаться висящего запроса, ничего
    // не посылая и не трогая RX-поток (0x18000bc7a..0x18000bd14)

    if (proto.isPending(CMD_INIT_MASTER, node)) {  // [особенность оригинала] цикл не waitResponse:
                                     // доставка со статусом '(' возвращается сразу,
                                     // non-block Wait выходит после Sleep(1)
      for (;;) {
        result = proto.checkResponse(CMD_INIT_MASTER, node, &status, &rlen, rdata);
        if (result == CPM_NoError) {
          if (status == 0)
            proto.setNodeId(node);
          return status;
        }
        if (result == CPM_Processing) {
          uint16_t c = proto.cancelRequest(CMD_INIT_MASTER, node);
          if (c != 0)
            return c;  // результат отмены как есть
        } else if (result != CPM_Wait) {
          return result;
        }
        Sys::MsSleep(1);
        if (!blockMode)
          return CPM_Wait;  // 40
      }
    }
  } else {
    result = com.open(port, 0xE1000);  // 921600
    if (result != 0)
      return result;
  }

  if (proto.rxActive())
    proto.stopRx();

  // команда инициализации; не sendMarked: startRx встаёт между записью
  // и отменой — фреймер должен начать с нуля до прихода ответа
  result = handshake();
  if (result != 0)
    return result;

  n = buildFrame(tx, CMD_INIT_MASTER, node, 1, &baudRate, 1);

  proto.markPending(CMD_INIT_MASTER, node);
  result = write(n, tx);
  if (result != 0)
    return result;

  proto.startRx();  // фреймер с нуля при каждом старте потока (были локальные переменные)
  result = proto.cancelRequest(CMD_INIT_MASTER, node);
  if (result != 0)
    return result;

  if (!blockMode)
    return CPM_Processing;  // 41 (0x18000be9c)

  // блок-цикл оригинала = стандартный waitResponse: блок-режим, '(' продолжает
  // ожидание, доставленный ошибочный статус возвращается без записи node-id
  result = proto.waitResponse(CMD_INIT_MASTER, node, blockMode, &status, &rlen, rdata);
  if (result != 0)
    return result;
  if (status == 0)
    proto.setNodeId(node);
  return status;  // 0 (0x18000be97) либо доставленный ошибочный статус
}

// ASCII-рукопожатие: "$00M\0" -> ответ должен начинаться с "!007565CPM"
uint16_t CPM_CTX::handshake(void) {
  uint8_t rb[512];
  uint16_t rn;
  uint16_t tryN;
  if (com.write(5, "$00M") != 0)  // 4 символа + NUL
    return CPM_ComPortErr;
  Sys::MsSleep(10);
  for (tryN = 0; tryN < 10; tryN++) {
    if (com.read(&rn, rb) == 0 && strncmp((const char *)rb, "!007565CPM", 10) == 0)
      return CPM_NoError;
    Sys::MsSleep(5);
  }
  return CPM_ComPortErr;  // [оригинал 0x18000bd61] любая неудача рукопожатия -> 3
}

uint16_t CPM_CTX::shutdown(void) {
  uint8_t tx[3];
  uint16_t w, n;

  n = buildFrame(tx, SHUTDOWN_TAG, 0, 0, NULL, 0);  // ':', 1, SHUTDOWN_TAG
  w = write(n, tx);
  if (w != 0)
    return w;  // [оригинал 0x180003bb0] 39 либо 38

  // [отступление от оригинала] stopRx теперь ДОЖИДАЕТСЯ выхода RX-потока
  // (оригинал: TerminateThread в произвольной точке — поток мог писать в
  // очереди параллельно со сбросом ниже). После stopRx() сброс безопасен.
  proto.stopRx();
  proto.setNodeId(DEV_EMPTY);

  proto.resetRequests();  // очистить все записи ожидания (граница pdo — см. ReqTable.hpp)
  proto.hub.resetForShutdown();  // события 0..2 и очереди, кроме qBoot — [protocol.md §8 п.3]

  com.close();
  return CPM_NoError;
}

void CPM_CTX::setFuncTimeout(uint32_t ms) {
  if (com.port() == 0)
    return;
  if (proto.nodeId() != DEV_EMPTY)
    proto.setFuncTimeout(ms);
}

uint16_t CPM_CTX::write(uint16_t len, const uint8_t *frame) {
  return com.write(len, frame);
}
