#ifndef EVENTHUB_HPP
#define EVENTHUB_HPP

//=========================================================================//
// АСИНХРОННЫЕ СОБЫТИЯ (EventHub.hpp / class EventHub)                      //
//=========================================================================//
// Всё, что устройство сообщает мастеру само, без запроса: записи событий
// 0x40..0x42 (EVT_REC), колбэки пользователя (ISR) и 7 очередей событий.
// Питание: Protocol::onFrame разбирает кадр CMD_MASTER_EVENT и вызывает
// EventHub::fire (разложить по очередям); Protocol::tick каждые 5 тиков
// дёргает fireIsr по непустым очередям; экспорты I7565CPM.cpp вынимают
// события геттерами Get*Node/Get*Data.

#include <stdint.h>
#include <string.h>          // memset
#include "ProtocolDefs.hpp"  // DEV_EMPTY, get_le16
#include "Queue.hpp"         // кольцевые очереди событий

#pragma pack(push, 1)

// Запись событий 0x40..0x42 (12 байт) @0x180014C90
typedef struct {
  uint32_t flag;
  uint32_t t0;
  uint8_t status;  // +8
  uint8_t data;    // +9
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
  EventHub() {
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
  void resetForShutdown(void) {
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
  void fire(uint8_t mask, const uint8_t *p) {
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
      QNMT e;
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

  // Вызвать ISR группы, если её очередь непуста (порядок — в Protocol::tick).
  template <typename T>
  void fireIsr(int group, const Queue<T, 256> &q) {
    if (!q.isEmpty() && isr[group] != NULL)
      isr[group]();
  }

  EVT_REC evt[10];  // @0x180014C90[24+8]: 0..2 — события 0x40..0x42,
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
