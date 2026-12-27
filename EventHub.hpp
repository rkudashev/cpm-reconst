#ifndef EVENTHUB_HPP
#define EVENTHUB_HPP

//=========================================================================//
// АСИНХРОННЫЕ СОБЫТИЯ (EventHub.hpp / class EventHub)                      //
//=========================================================================//
// Всё, что устройство сообщает мастеру само, без запроса: записи событий
// 0x40..0x42 (EVT_REC), колбэки пользователя (ISR) и 7 очередей событий.
// Питание: Protocol::onFrame разбирает кадр CMD_MASTER_EVENT и вызывает
// EventHub::fire (разложить по очередям); Protocol::tick каждые 5 тиков
// зовёт EventHub::dispatchIsr (обход ISR по непустым очередям — порядок
// оригинала живёт здесь); экспорты I7565CPM.cpp вынимают события
// popBoot/popEmcy/... и ставят/снимают ISR через installIsr/removeIsr.
// Состояние (записи evt, таблица isr, очереди) закрыто; Protocol работает с
// записями событий только через методы (eventRecord + методы EVT_REC).
// Реализация — EventHub.cpp; в заголовке только контракты (и шаблон
// fireIsr — он инстанцируется по типу очереди на месте вызова).

#include <stdint.h>
#include "I7565CPM.h"  // CPM_NoError / CPM_NodeErr (installIsr/removeIsr)
#include "ProtocolDefs.hpp"  // Command, REC_PENDING/FREE, DEV_EMPTY/OK (EVT_REC)
#include "Queue.hpp"   // кольцевые очереди событий

#pragma pack(push, 1)

// Запись событий 0x40..0x42 (12 байт) @0x180014C90. Поля закрыты —
// состояние меняют методы EventHub (markEventPending/deliverEventStatus/...)
// и сама запись; Protocol читает её через EventHub::eventRecord().
typedef struct {
  bool isPending(void) const {
    return flag == REC_PENDING;
  }
  uint8_t status(void) const {
    return status_;
  }
  void setStatus(uint8_t st) {
    status_ = st;
  }
  uint8_t data(void) const {
    return data_;
  }
  void setData(uint8_t d) {
    data_ = d;
  }
  // Взвести ожидание подтверждения устройства ( slave-режим, 0x41/0x42).
  void markPending(uint32_t now) {
    flag = REC_PENDING;
    t0 = now;
  }
  bool withinWindow(uint32_t now, uint32_t timeout) const {
    return now <= t0 + timeout;
  }
  // Ответ доставлен: полная очистка (t0, flag, data, status).
  void release(void) {
    t0 = 0;
    flag = REC_FREE;
    data_ = 0;
    status_ = DEV_EMPTY;
  }
  // Таймаут ожидания: status не трогается (см. Protocol::checkResponse).
  void abandon(void) {
    data_ = 0;
    t0 = 0;
    flag = REC_FREE;
  }
  // Сброс при Shutdown (EventHub::resetForShutdown): t0 не трогается.
  void resetShallow(void) {
    flag = REC_FREE;
    status_ = DEV_EMPTY;
    data_ = 0;
  }

 private:
  uint32_t flag;
  uint32_t t0;
  uint8_t status_;  // +8
  uint8_t data_;    // +9
  uint8_t unused[2];
} EVT_REC;

#pragma pack(pop)

// Таблица ISR: 7 групп по 8 слотов @0x180014AD0..0x180014C50, шаг группы 0x40
typedef void (*CPM_ISR)(void);
enum {
  ISR_REMOTEPDO = 0,  // 0x180014AD0
  ISR_RXPDO = 1,      // 0x180014B10
  ISR_WRITESDO = 2,   // 0x180014B50
  ISR_READSDO = 3,    // 0x180014B90
  ISR_NMTERR = 4,     // 0x180014BD0
  ISR_EMCY = 5,       // 0x180014C10
  ISR_BOOTUP = 6,     // 0x180014C50
  ISR_GROUP_COUNT
};

// ---- Кольцевые очереди событий (глобальные, по 256 записей) ----
#pragma pack(push, 1)
typedef struct {
  uint8_t node;
} QBOOT;  // ориг. 2 (+slot)
typedef struct {
  uint8_t b[9];
} QEMCY;  // ориг. 10 (+slot): b[0]=узел, b[1..8]=EMCY (см. GetEMCYData)
typedef struct {
  uint8_t node, mode;
} QNMT;  // ориг. 3 (+slot)
typedef struct {
  uint16_t index;
  uint8_t sub;
} QRSDO;  // ориг. 5 (+slot,pad); кадр: pad,idx16,sub
typedef struct {
  uint8_t len;
  uint8_t d[9];
} QWSDO;  // ориг. 10 (+slot)
typedef struct {
  uint16_t cobid;
} QRPDO;  // ориг. 3 (+slot)
typedef struct {
  uint16_t cobid;
  uint8_t len;
  uint8_t d[8];
} QXPDO;  // ориг. 12 (+slot)
#pragma pack(pop)

// [оригинал] массивы+BYTE-индексы по адресам:
// boot: массив+0x180530572(tail)/...573(head), emcy: ...574/575, nmt: ...576/577,
// rsdo: 0x1805314A0/A1, wsdo: A2/A3, rpdo: A4/A5, xpdo: A6/A7.
// Queue<> воспроизводит их семантику (головка=head, хвост=tail, вытеснение
// старейшего при переполнении) — см. Queue.hpp.

// Асинхронные события одного контекста.
class EventHub {
 public:
  EventHub();  // ISR/evt обнулены, у свободной записи status=0xFF (ориг. CtxInit)

  // Сброс при Shutdown: события 0..2 и очереди, КРОМЕ qBoot (счётчики
  // BootUp переживают Shutdown — [protocol.md §8 п.3], квирк оригинала).
  void resetForShutdown(void);

  // Разложить поля события по очередям — бывш. FireEvent.
  void fire(uint8_t mask, const uint8_t *p);

  // Обход ISR: вызвать колбэк группы, если её очередь непуста
  // (порядок — оригинала; бывш. список из семи fireIsr в Protocol::tick).
  void dispatchIsr(void);

  // Запись события 0x41/0x42 — «в полёте»: ждём подтверждения устройства
  // (ответы slave-режима). EVT_REC ≠ RequestRecord — Protocol::markPending
  // не подходит.
  void markEventPending(uint16_t cmd);

  // --- приём событий (вызывает Protocol::onFrame / checkResponse) ---
  // Кадр-статус для класса cls (0x40..0x48): статус — в запись, если она
  // ожидает. Маска CMD_MASTER_EVENT — в запись 0x40. Запись класса — для
  // пошагового опроса (поля закрыты, доступ только через методы EVT_REC).
  void deliverEventStatus(uint8_t cls, uint8_t st);
  void noteEventMask(uint8_t mask);
  EVT_REC &eventRecord(Command cmd);

  // Установка/снятие ISR. masterNode — node-id мастера: при slaveOnly и
  // masterNode == 0 — CPM_NodeErr. Установка в занятую группу — CPM_NoError
  // без замены и без проверки Node (как в оригинале).
  uint16_t installIsr(int group, CPM_ISR fn, bool slaveOnly, uint8_t masterNode);
  uint16_t removeIsr(int group, bool slaveOnly, uint8_t masterNode);
  bool isrInstalled(int group) const;

  // Достать событие из очереди: false — очередь пуста (экспорт вернёт
  // CPM_DataEmpty). Разбор полей — на стороне экспорта (геттеры с квирками).
  bool popBoot(QBOOT &out);
  bool popEmcy(QEMCY &out);
  bool popNmt(QNMT &out);
  bool popRsdo(QRSDO &out);
  bool popWsdo(QWSDO &out);
  bool popRpdo(QRPDO &out);
  bool popXpdo(QXPDO &out);

 private:
  // Вызвать ISR группы, если её очередь непуста (обходит dispatchIsr).
  template <typename T>
  void fireIsr(int group, const Queue<T, 256> &q) {
    if (!q.isEmpty() && isr[group] != NULL)
      isr[group]();
  }

  EVT_REC evt[10];               // @0x180014C90[24+8]: 0..2 — события 0x40..0x42,
                                 // 9 — квирк-запись BootUp (ориг. слот*3+9);
                                 // [особенность оригинала] индексируется до 9 —
                                 // в оригинале выходило за [8][3]
  CPM_ISR isr[ISR_GROUP_COUNT];  // @0x180014AD0[7][8]

  Queue<QBOOT, 256> qBoot;  // очереди событий — СВОИ у каждого контекста
  Queue<QEMCY, 256> qEmcy;  // (в оригинале были общими на все слоты)
  Queue<QNMT, 256> qNmt;
  Queue<QRSDO, 256> qRsdo;
  Queue<QWSDO, 256> qWsdo;
  Queue<QRPDO, 256> qRpdo;
  Queue<QXPDO, 256> qXpdo;

};

#endif  // EVENTHUB_HPP
