#ifndef PROTOCOLDEFS_HPP
#define PROTOCOLDEFS_HPP

//=========================================================================//
// СЛОВАРЬ ПРОТОКОЛА (ProtocolDefs.hpp)                                     //
//=========================================================================//
// Константы и перечисления, общие для всех уровней протокола и экспортов
// (включают ReqTable.hpp, EventHub.hpp, Protocol.hpp, I7565CPM.cpp).
// Кроме Command — тонкий тип «код команды + её свойства» (таблица команд
// ниже); логики в нём нет, это часть словаря.
// Все значения — из оригинальной DLL; формат кадров и статусы см. ниже,
// полная документация — docs/protocol.md.
//
//  Кадр:  ':' (0x3A) | LEN | PAYLOAD[LEN]  (LEN = длина полезной нагрузки)
//  Команда (PC -> устройство):  PAYLOAD = { CLASS, id, параметры... }
//    - 16-битные поля в кадрах КОМАНД передаются little-endian;
//    - в ОТВЕТАХ SDO-чтения индекс идёт big-endian ([idx_hi][idx_lo][sub]).
//  Ответ-статус (устройство -> PC): { CLASS|0x80, id, x, STATUS }  (LEN=4)
//  Ответ-данные:  { CLASS, id, x, данные... }  (старший бит CLASS сброшен)

#include <stdint.h>

//-------------------------------------------------------------------------
// Байтовые константы кадра и статусов прошивки
//-------------------------------------------------------------------------
enum : uint8_t {
  FRAME_MARK = 0x3A,  // байт-маркер начала кадра (':')

  // Полезная нагрузка кадров служебных операций (после LEN):
  CANCEL_TAG = 0x60,     // кадр отмены: {':',3|4,0x60,класс,id}
  SEG_NEXT_TAG = 0x22,   // «прислать следующий сегмент»: {':',2,0x22,класс}
  KEEPALIVE_TAG = 0x40,  // keep-alive: {':',1,0x40}
  SHUTDOWN_TAG = 0x03,   // выключение: {':',1,0x03}

  // Статусы прошивки/записей:
  DEV_OK = 0x00,  // «успех» — финальный статус в кадрах-ответах и доставленных записях
  DEV_PROCESSING = 0x28,  // '(' — «команда принята, выполняется»
  DEV_EMPTY = 0xFF        // запись пуста
};

// Значения REQ_REC.flag / EVT_REC.flag — бинарный защёлк «клетка занята/свободна»
// (вся стадийность ответа — в status, см. REQ_REC в ReqTable.hpp):
enum : uint8_t {
  REC_FREE = 0,  // свободна: RX игнорирует кадры на эту координату, экспорт шлёт новый запрос
  REC_PENDING = 1  // в полёте: взведена markPending(); повторный вызов дожидается, не перезапускает
};

// Максимальный размер ответа, принимаемого в оперативный буфер записи
// (REQ_REC.buf). Большие ответы — через .seg-файл (см. Protocol::onSdoReadSegment).
enum {
  REC_BUF_MAX = 0x400
};

//-------------------------------------------------------------------------
// Режим ожидания завершения команды — параметр BlockMode всех ожидающих API.
// Значения совпадают с оригиналом; неявно преобразуется из/в BYTE, поэтому
// экспортируемые функции передают свой BlockMode без явных приведений.
//   non-block: функция возвращается сразу — CPM_Wait (40), пока ответ не
//   принят устройством; CPM_Processing (41) — сразу после отправки.
//   block: цикл Sleep(1) внутри функции до доставки/таймаута.
//-------------------------------------------------------------------------
struct WaitMode {
  uint8_t v;
  WaitMode(uint8_t b = 0);  // неявно из BYTE: экспорты передают BlockMode как есть
  operator uint8_t() const;
};

//-------------------------------------------------------------------------
// Классы команд (первый байт полезной нагрузки). 1..0x2A — node-ориентированные
// (записи в ReqTable::pdo, id = node-id мастера), 0x30..0x3A — COB-ID-ориентированные
// (записи в ReqTable::sdo, id = COB-ID), 0x40+ — события/ответы slave-режима.
//-------------------------------------------------------------------------
enum CpmCmd : uint8_t {
  CMD_INIT_MASTER = 0x02,
  CMD_SHUTDOWN = 0x03,
  CMD_GET_FIRMWARE_VER = 0x05,
  CMD_SET_MASTER_MODE = 0x06,
  CMD_GET_MASTER_MODE = 0x07,
  CMD_SCAN_NODE = 0x08,
  CMD_GET_NODE_LIST = 0x09,
  CMD_ADD_NODE = 0x0A,
  CMD_REMOVE_NODE = 0x0B,
  CMD_NMT_GUARDING = 0x0C,
  CMD_NMT_HEARTBEAT = 0x0D,
  CMD_NMT_CHANGE_STATE = 0x0E,
  CMD_NMT_GET_STATE = 0x0F,
  CMD_SDO_READ = 0x10,
  CMD_SDO_WRITE = 0x11,
  CMD_SDO_ABORT = 0x12,
  CMD_INSTALL_PDO = 0x13,
  CMD_REMOVE_PDO = 0x14,
  CMD_GET_RX_PDO_ID = 0x15,
  CMD_GET_TX_PDO_ID = 0x16,
  CMD_CHANGE_SYNC_ID = 0x17,
  CMD_CHANGE_EMCY_ID = 0x18,
  CMD_GET_SYNC_ID = 0x19,
  CMD_GET_EMCY_ID = 0x1A,
  CMD_READ_LAST_EMCY = 0x1B,
  CMD_INSTALL_PDO_LIST = 0x1C,
  CMD_REMOVE_PDO_LIST = 0x1D,
  CMD_SET_SYNC_LIST = 0x1E,
  CMD_SET_EMCY_LIST = 0x1F,
  CMD_GET_CYCLIC_SYNC = 0x20,
  CMD_SET_PDO_POLLING = 0x23,
  CMD_GET_MULTI_PDO = 0x24,
  CMD_GET_CAN_STATUS = 0x27,
  CMD_REMOVE_RESET_NODE = 0x29,
  CMD_DELAY_RESP_TIMEOUT = 0x2A,
  CMD_PDO_WRITE = 0x30,
  CMD_PDO_REMOTE = 0x31,
  CMD_CHANGE_PDO_ID = 0x32,
  CMD_DYNAMIC_PDO = 0x33,
  CMD_PDO_USE_ENTRY = 0x34,
  CMD_PDO_TX_TYPE = 0x35,
  CMD_PDO_EVENT_TIMER = 0x36,
  CMD_GET_PDO_MAP_INFO = 0x37,
  CMD_GET_PDO_LAST_DATA = 0x38,
  CMD_SEND_SYNC_MSG = 0x39,
  CMD_PDO_INHIBIT_TIME = 0x3A,
  CMD_MASTER_EVENT = 0x40,     // событие-маска (BootUp/EMCY/...)
  CMD_RESP_MASTER_SDO = 0x41,  // ответ slave-мастера на SDO-чтение
  CMD_RESP_MASTER_PDO = 0x42,  // ответ slave-мастера на Remote-PDO
  CMD_MASTER_BOOTUP = 0x49     // посылка boot-up мастера
};

//-------------------------------------------------------------------------
// Команда: код класса + свойства из таблицы COMMANDS (ProtocolDefs.cpp).
// Ядро команды (Protocol::cmdVoid/cmdData/checkResponse/...) принимает
// Command: как строить кадр (idBytes) и где искать запись (диапазон
// класса) решает дескриптор, а не каждый экспорт по отдельности.
// Неявно строится из CMD_* / BYTE (как WaitMode) — экспорты передают
// константу как есть; в обратную сторону отдает только код (ReqTable и
// buildFrame ничего кроме кода не знают).
//-------------------------------------------------------------------------
struct CommandClass {
  uint8_t code;     // класс — первый байт полезной нагрузки
  uint8_t idBytes;  // id в кадре команды: 0 — нет, 1 — node-id, 2 — COB-ID (LE16)
};

struct Command {
  Command(uint8_t c = 0);
  operator uint8_t() const;

  // Диапазоны классов (границы веток checkResponse / RX-диспетчера).
  bool isPdoClass() const;    // 1..0x2A      — запись в ReqTable::pdo, id = node
  bool isSdoChannel() const;  // 0x30..0x3A   — запись в ReqTable::sdo, id = COB-ID
  bool isEventClass() const;  // 0x40..0x48   — запись события, кадр отмены {',3,0x60,cmd,id}

  // id в кадре команды — из таблицы COMMANDS (0 для класса вне таблицы).
  int idBytes() const;

  uint8_t code;
};

// Те же диапазоны для «голого» кода (ReqTable работает с uint16_t).
bool isPdoClass(uint16_t cmd);    // 1..0x2A
bool isSdoChannel(uint16_t cmd);  // 0x30..0x3A

//-------------------------------------------------------------------------
// Биты маски в кадре события CMD_MASTER_EVENT (байт p[3]). Каждому биту
// соответствуют очередь EventHub::qXxx и ISR-группа; поля события идут с
// p[4] в порядке битов ниже (от 0x40 к 0x01). См. EventHub::fire / Protocol::assembleFrames.
// Полная спецификация с раскладкой полей: docs/protocol.md §5.3.
//-------------------------------------------------------------------------
enum EvtMask : uint8_t {
  EVTM_BOOTUP = 0x40,     // узел поднялся {Node}                  → qBoot / ISR_BOOTUP
  EVTM_EMCY = 0x20,       // аварийная ситуация {Node, 8 байт}     → qEmcy / ISR_EMCY
  EVTM_NMTERR = 0x10,     // guarding/heartbeat {Node, Mode}       → qNmt / ISR_NMTERR
  EVTM_READSDO = 0x08,    // SDO-чтение к мастеру {pad,idx16,sub}  → qRsdo / ISR_READSDO
  EVTM_WRITESDO = 0x04,   // SDO-запись к мастеру {len, данные}    → qWsdo / ISR_WRITESDO
  EVTM_REMOTEPDO = 0x02,  // Remote-PDO к мастеру {LE16 cobid}     → qRpdo / ISR_REMOTEPDO
  EVTM_RXPDO = 0x01       // Rx-PDO к мастеру {LE16 cobid,len,данные} → qXpdo / ISR_RXPDO
};

//-------------------------------------------------------------------------
// Порядок байтов: поля кадров little-endian (в ответах SDO-чтения индекс
// идёт big-endian, но его читают напрямую байтами, не этими хелперами).
// Реализация в ProtocolDefs.cpp.
//-------------------------------------------------------------------------
void put_le16(uint8_t *p, int off, uint16_t v);
void put_le32(uint8_t *p, int off, uint32_t v);
uint16_t get_le16(const uint8_t *p, int off);
uint32_t get_le32(const uint8_t *p, int off);

#endif  // PROTOCOLDEFS_HPP
