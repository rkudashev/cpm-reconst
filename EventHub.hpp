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
// Реализация — EventHub.cpp; в заголовке только контракты (и шаблон
// fireIsr — он инстанцируется по типу очереди на месте вызова).

#include <stdint.h>
#include "Queue.hpp"  // кольцевые очереди событий

#pragma pack(push, 1)

// Запись событий 0x40..0x42 (12 байт) @0x180014C90
struct EVT_REC {
  uint32_t flag;
  uint32_t t0;
  uint8_t status;  // +8
  uint8_t data;    // +9
  uint8_t unused[2];
};

#pragma pack(pop)

// Таблица ISR: 7 групп по 8 слотов @0x180014AD0..0x180014C50, шаг группы 0x40
using CPM_ISR = void (*)(void);

enum class ISR : uint8_t {
  REMOTE_PDO  = 0,  // 0x180014AD0
  RX_PDO      = 1,  // 0x180014B10
  WRITE_SDO   = 2,  // 0x180014B50
  READ_SDO    = 3,  // 0x180014B90
  NMT_ERR     = 4,  // 0x180014BD0
  EMCY        = 5,  // 0x180014C10
  BOOT_UP     = 6,  // 0x180014C50
  GROUP_COUNT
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

  // Вызвать ISR группы, если её очередь непуста (порядок — в Protocol::tick).
  template <typename T>
  void fireIsr(ISR group, const Queue<T, 256> &q) {
    uint8_t index = static_cast<uint8_t>(group);

    if (!q.isEmpty() && isr[index] != NULL) {
      isr[index]();
    }
  }

  bool haveIsr(ISR group);

  void setIsr(ISR group, CPM_ISR func);

  EVT_REC evt[10];               // @0x180014C90[24+8]: 0..2 — события 0x40..0x42,
                                 // 9 — квирк-запись BootUp (ориг. слот*3+9);
                                 // [особенность оригинала] индексируется до 9 —
                                 // в оригинале выходило за [8][3]
  CPM_ISR isr[static_cast<uint8_t>(ISR::GROUP_COUNT)];  // @0x180014AD0[7][8]

  Queue<QBOOT, 256> qBoot;  // очереди событий — СВОИ у каждого контекста
  Queue<QEMCY, 256> qEmcy;  // (в оригинале были общими на все слоты)
  Queue<QNMT, 256> qNmt;
  Queue<QRSDO, 256> qRsdo;
  Queue<QWSDO, 256> qWsdo;
  Queue<QRPDO, 256> qRpdo;
  Queue<QXPDO, 256> qXpdo;
};

#endif  // EVENTHUB_HPP
