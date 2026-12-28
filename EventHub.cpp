//=========================================================================//
// АСИНХРОННЫЕ СОБЫТИЯ (реализация)                                         //
//=========================================================================//

#include "EventHub.hpp"

#include <string.h>          // memset/memcpy
#include "ProtocolDefs.hpp"  // DEV_EMPTY, get_le16

EventHub::EventHub() {
  // [оригинал CtxInit] таблица ISR и записи событий обнуляются, затем
  // у свободной записи события status = 0xFF, а не 0: иначе checkResponse
  // для 0x41/0x42 (и для чужой записи evt[9] у BootUp) сразу видит
  // «доставленный» статус 0 — ResponseMasterSDO/PDO не ждали
  // подтверждения, а MasterSendBootupMsg после ошибки записи возвращал 0.
  memset(isr, 0, sizeof(isr));
  memset(evt, 0, sizeof(evt));
  for (int i = 0; i < (int)(sizeof(evt) / sizeof(evt[0])); i++)
    evt[i].status = DEV_EMPTY;
}

// Сброс при Shutdown: события 0..2 и очереди, КРОМЕ qBoot (счётчики
// BootUp переживают Shutdown — [protocol.md §8 п.3], квирк оригинала).
void EventHub::resetForShutdown(void) {
  for (int s = 0; s < 3; s++) {
    evt[s].flag = REC_FREE;
    evt[s].status = DEV_EMPTY;
    evt[s].data = 0;
  }

  qEmcy.clear();
  qNmt.clear();
  qRsdo.clear();
  qWsdo.clear();
  qRpdo.clear();
  qXpdo.clear();
}

// Разложить поля события по очередям — бывш. FireEvent.
void EventHub::fire(uint8_t mask, const uint8_t *p) {
  uint16_t off = 4;  // [оригинал] поля после p[3]=маска
  if (mask & EVTM_BOOTUP) {
    QBOOT e;
    e.node = p[off];
    off += 1;
    qBoot.push(e);
  }
  if (mask & EVTM_EMCY) {  // 9 байт как есть (квирк геттера)
    QEMCY e;
    memcpy(e.b, p + off, 9);
    off += 9;
    qEmcy.push(e);
  }
  if (mask & EVTM_NMTERR) {
    QNMT e = {};  // нулевой старт: cppcheck не видит сквозь memcpy(&e.node,2),
                  // что поле mode (соседнее в упакованной структуре) тоже перезаписано
    memcpy(&e.node, p + off, 2);
    off += 2;
    qNmt.push(e);
  }
  if (mask & EVTM_READSDO) {
    QRSDO e;
    e.index = get_le16(p, off + 1);  // кадр: [pad][idx16][sub] — pad пропускается
    e.sub = p[off + 3];
    off += 4;
    qRsdo.push(e);
  }
  if (mask & EVTM_WRITESDO) {
    QWSDO e;
    memcpy(&e.len, p + off, p[off] + 1);
    off = (uint16_t)(off + p[off] + 1);
    qWsdo.push(e);
  }
  if (mask & EVTM_REMOTEPDO) {
    QRPDO e;
    memcpy(&e.cobid, p + off, 2);
    off += 2;
    qRpdo.push(e);
  }
  if (mask & EVTM_RXPDO) {
    QXPDO e;
    memcpy(&e.cobid, p + off, 2);
    e.len = p[off + 2];
    memcpy(e.d, p + off + 3, p[off + 2]);
    qXpdo.push(e);
  }
}

bool EventHub::haveIsr(ISR group) {
  uint8_t index = static_cast<uint8_t>(group);
  return isr[index] != NULL;
}

void EventHub::setIsr(ISR group, CPM_ISR func) {
  uint8_t index = static_cast<uint8_t>(group);
  isr[index] = func;
}
