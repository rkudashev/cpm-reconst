//=========================================================================//
// АСИНХРОННЫЕ СОБЫТИЯ (реализация)                                         //
//=========================================================================//

#include "EventHub.hpp"

#include <string.h>          // memset/memcpy
#include "ProtocolDefs.hpp"  // DEV_EMPTY, get_le16
#include "Sys.hpp"           // Sys::TickMs (markEventPending)

EventHub::EventHub() {
  // [оригинал CtxInit] таблица ISR и записи событий обнуляются, затем
  // у свободной записи события status = 0xFF, а не 0: иначе checkResponse
  // для 0x41/0x42 (и для чужой записи evt[9] у BootUp) сразу видит
  // «доставленный» статус 0 — ResponseMasterSDO/PDO не ждали
  // подтверждения, а MasterSendBootupMsg после ошибки записи возвращал 0.
  memset(isr, 0, sizeof(isr));
  memset(evt, 0, sizeof(evt));
  for (int i = 0; i < (int)(sizeof(evt) / sizeof(evt[0])); i++)
    evt[i].setStatus(DEV_EMPTY);
}

// Сброс при Shutdown: события 0..2 и очереди, КРОМЕ qBoot (счётчики
// BootUp переживают Shutdown — [protocol.md §8 п.3], квирк оригинала).
void EventHub::resetForShutdown(void) {
  for (int s = 0; s < 3; s++) {
    evt[s].resetShallow();
  }

  qEmcy.clear();
  qNmt.clear();
  qRsdo.clear();
  qWsdo.clear();
  qRpdo.clear();
  qXpdo.clear();
}

// Обход ISR по непустым очередям — порядок оригинала (бывш. список
// семи fireIsr в Protocol::tick; сам счётчик «каждое 5-е обращение» — там же).
void EventHub::dispatchIsr(void) {
  fireIsr(ISR_BOOTUP, qBoot);
  fireIsr(ISR_EMCY, qEmcy);
  fireIsr(ISR_NMTERR, qNmt);
  fireIsr(ISR_READSDO, qRsdo);
  fireIsr(ISR_WRITESDO, qWsdo);
  fireIsr(ISR_REMOTEPDO, qRpdo);
  fireIsr(ISR_RXPDO, qXpdo);
}

// Запись события 0x41/0x42 — «в полёте» (бывш. три строки в
// ResponseMasterSDO/ResponseMasterPDO: evt = &hub.evt[n], flag, t0).
void EventHub::markEventPending(uint16_t cmd) {
  evt[cmd - 0x40].markPending(Sys::TickMs());
}

// Ответ устройства на событие класса cls (0x40..0x48): статус — в запись,
// если она ожидает.
void EventHub::deliverEventStatus(uint8_t cls, uint8_t st) {
  EVT_REC &rec = evt[cls - 0x40];
  if (rec.isPending())
    rec.setStatus(st);
}

// Пришло событие CMD_MASTER_EVENT: маска — в запись 0x40 (бывш. две строки в
// Protocol::onFrame).
void EventHub::noteEventMask(uint8_t mask) {
  evt[0].setData(mask);
  evt[0].setStatus(DEV_OK);
}

// Запись события для опроса (Protocol::checkResponse): по коду класса.
EVT_REC &EventHub::eventRecord(Command cmd) {
  return evt[cmd.code - 0x40];
}

// Установка ISR (бывш. InstallIsr в I7565CPM.cpp; готовность мастера
// по-прежнему проверяет экспорт — здесь только правила самой таблицы).
uint16_t EventHub::installIsr(int group, CPM_ISR fn, bool slaveOnly, uint8_t masterNode) {
  if (isr[group] != NULL)
    return CPM_NoError;  // слот занят — 0 без проверки Node (0x180001abd)
  if (slaveOnly && masterNode == 0)
    return CPM_NodeErr;
  isr[group] = fn;
  return CPM_NoError;
}

uint16_t EventHub::removeIsr(int group, bool slaveOnly, uint8_t masterNode) {
  if (slaveOnly && masterNode == 0)
    return CPM_NodeErr;
  isr[group] = NULL;
  return CPM_NoError;
}

bool EventHub::isrInstalled(int group) const {
  return isr[group] != NULL;
}

// Достать элемент из очереди, если она не пуста.
template <typename T>
static bool takeFrom(Queue<T, 256> &q, T &out) {
  if (q.isEmpty())
    return false;
  out = q.pop();
  return true;
}

bool EventHub::popBoot(QBOOT &out) {
  return takeFrom(qBoot, out);
}

bool EventHub::popEmcy(QEMCY &out) {
  return takeFrom(qEmcy, out);
}

bool EventHub::popNmt(QNMT &out) {
  return takeFrom(qNmt, out);
}

bool EventHub::popRsdo(QRSDO &out) {
  return takeFrom(qRsdo, out);
}

bool EventHub::popWsdo(QWSDO &out) {
  return takeFrom(qWsdo, out);
}

bool EventHub::popRpdo(QRPDO &out) {
  return takeFrom(qRpdo, out);
}

bool EventHub::popXpdo(QXPDO &out) {
  return takeFrom(qXpdo, out);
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
