#ifndef PROTOCOL_HPP
#define PROTOCOL_HPP

//=========================================================================//
// ПРОТОКОЛ PC <-> УСТРОЙСТВО (Protocol.hpp / class Protocol)               //
//=========================================================================//
// Контракты ядра протокола реконструкции I7565CPM; реализация — Protocol.cpp.
// Собирает три уровня:
//   ReqTable (ReqTable.hpp) — таблицы записей ожидания REQ_REC;
//   EventHub (EventHub.hpp) — события, ISR-колбэки, 7 очередей;
//   class Protocol (здесь + Protocol.cpp) — кодек + приём + ядро команды.
//
// Оглавление (разделы §К.1..§К.4 живут в Protocol.cpp):
//   словарь протокола .............. ProtocolDefs.hpp/.cpp (константы, Command + COMMANDS, le-хелперы)
//   записи ожидания ................ ReqTable.hpp/.cpp     (REQ_REC + ReqTable)
//   события/ISR/очереди ............ EventHub.hpp/.cpp    (EVT_REC, ISR, Q*, EventHub)
//   §К.1  кадры .................... Frame, buildFrame/Data, markPending (Protocol.cpp)
//   §К.2  class Protocol — карта (здесь)
//   §К.3  приём и RX-поток ......... startRx / stopRx / rxActive / runRx /
//                                    assembleFrames / rxFailed / tick / onFrame / onSdoReadSegment
//   §К.4  ядро команды ............. checkResponse / cancelRequest / waitResponse /
//                                    sendMarked / cmdVoid / cmdVoidTx / cmdData / waitAck
//
// Транспорт не выбирается: класс получает ComPort& и не знает, как байты
// ходят по проводу. RX-поток приёма — тоже здесь (ориг. FUN_1800035A0 был
// потоком целиком): runRx читает link и питает фреймер; старт/стоп —
// startRx/stopRx. EDS-поток остаётся снаружи (EdsRunner, Eds.hpp): ему
// нужен контекст и экспортируемые API. Время — через Sys.hpp
// (Sys::TickMs/Sys::MsSleep). Windows-типов здесь нет.
//
// Партнёр файла в оригинале: FUN_180001010..FUN_1800035A0 (ядро протокола).
// Особенности/баги оригинала сохранены намеренно; места помечены
// «[особенность оригинала]» или «[protocol.md §8 п.N]» — расшифровка там же.
//*****************************************************************************

#include <stdint.h>
#include "I7565CPM.h"        // коды ошибок CPM_*
#include "Sys.hpp"           // Sys::TickMs/Sys::MsSleep
#include "ComPort.hpp"       // транспорт: class ComPort
#include "ProtocolDefs.hpp"  // словарь протокола: константы, CpmCmd, WaitMode
#include "ReqTable.hpp"      // REQ_REC + таблицы записей
#include "EventHub.hpp"      // EVT_REC, ISR, очереди + EventHub
#include "Thread.hpp"        // поток приёма

//-------------------------------------------------------------------------
// §К.1 КАДРЫ (реализация в Protocol.cpp)
//-------------------------------------------------------------------------

// Собрать кадр {':', LEN, cmd, id[idBytes], params[nParams], data[dataLen]}.
// idBytes: 0 — без id, 1 — node-id, 2 — COB-ID (little-endian). Хвост data —
// данные переменной длины одним memcpy (SDO-запись, ответы slave-режима).
// LEN = 1 + idBytes + nParams + dataLen; возвращает полную длину кадра (LEN + 2).
uint16_t buildFrameData(uint8_t *tx, uint8_t cmd, uint16_t id, int idBytes, const uint8_t *params, uint16_t nParams,
                        const uint8_t *data, uint16_t dataLen);

// Кадр без хвостовых данных — вырожденный случай buildFrameData.
uint16_t buildFrame(uint8_t *tx, uint8_t cmd, uint16_t id, int idBytes, const uint8_t *params, uint16_t nParams);

//=========================================================================//
// §К.2 class Protocol — КАРТА                                              //
//=========================================================================//

class Protocol {
 public:
  explicit Protocol(ComPort &link);

  EventHub hub;          // события, ISR, очереди

  // --- RX-поток приёма ---
  // Запуск: сбрасывает фреймер и стартует поток (ориг. FUN_180003940; в
  // оригинале состояние было локальными переменными потока и умирало вместе
  // с ним). Остановка: кооперативная — тело само выходит по флагу, join
  // до ~1 мс (ориг. FUN_180001670; [отступление от оригинала] было
  // GetExitCodeThread+TerminateThread в произвольной точке).
  void startRx(void);
  void stopRx(void);
  bool rxActive(void) const;  // поток приёма запущен

  // --- ядро команды (вызывают экспортируемые функции) ---
  // cmd — Command: код класса (CMD_*) и его свойства из таблицы COMMANDS
  // (id в кадре, диапазон записей); id — адрес записи ожидания (node или COB-ID).
  uint16_t checkResponse(Command cmd, uint16_t id, uint8_t *pStatus, uint32_t *pLen, uint8_t *pData);
  uint16_t cancelRequest(Command cmd, uint16_t id);
  uint16_t waitResponse(Command cmd, uint16_t id, WaitMode block, uint8_t *pSt, uint32_t *pLen, uint8_t *buf);
  uint16_t sendMarked(const uint8_t *frame, uint16_t frameLen, Command cmd, uint16_t recId, bool ignoreWriteErr);
  // data — куда класть данные ответа при ожидании (NULL — внутренний скретч,
  // данные отбрасываются). Нужен экспортам, читающим данные и в ветке «запрос
  // уже в полёте» (ScanNode/GetNodeList -> NodeList).
  uint16_t cmdVoid(Command cmd, uint16_t id, const uint8_t *params, uint16_t nParams,
                   WaitMode block, bool ignoreWriteErr, uint8_t *data = NULL);
  // cmdVoid с раздельными id: TX-кадр строится с txId, а запись/отмена/ожидание —
  // по recId (динамический PDO: в кадре параметр Node, запись адресуется COB-ID).
  uint16_t cmdVoidTx(Command cmd, uint16_t recId, uint16_t txId, const uint8_t *params, uint16_t nParams,
                      WaitMode block, bool ignoreWriteErr, uint8_t *data = NULL);
  uint16_t cmdData(Command cmd, uint16_t id, const uint8_t *params, uint16_t nParams,
                   WaitMode block, bool ignoreWriteErr, uint8_t *data, uint32_t *pLen, uint8_t *pSt);
  uint16_t waitAck(Command cmd);
  void sendKeepAlive(void);  // оригинал FUN_1800034F0

  // --- состояние мастера --- (пишет только сеанс CPM_CTX: CpmCtx.hpp)
  uint8_t nodeId(void) const;            // 0xFF = не инициализирован
  void setNodeId(uint8_t id);
  void setFuncTimeout(uint32_t ms);      // таймаут ожидания, мс; по умолчанию 1000

  void markPending(Command cmd, uint16_t id);

  bool isPending(Command cmd, uint16_t id) const;
  void resetNode(uint8_t node);
  void resetRequests(void);

 private:
  // --- состояние мастера (ориг. 0x180530578[8] / 0x180530580[8]) ---
  // Объявлены до link: порядок совпадает со списком инициализации.
  uint8_t nodeId_;        // 0xFF = не инициализирован
  uint32_t funcTimeout_;  // таймаут ожидания, мс; по умолчанию 1000

  // Освободить buf записи и сбросить её в «свободна»
  // (бывшие 4 копии эпилога в checkResponse/cancelRequest).
  void clearRec(RequestRecord *r);

  void onFrame(uint16_t flen, const uint8_t *p);
  void onSdoReadSegment(uint16_t flen, const uint8_t *p, RequestRecord *result);

  // --- приём: фреймер и его питание (внутренности RX-потока) ---
  static uint32_t rxEntry(void *p);  // трамплин для контракта ThreadFn
  void runRx(void);                  // тело потока приёма (ориг. FUN_1800035A0)
  // Сброс фреймера: при каждом старте RX-потока (startRx).
  void resetRx(void);
  void assembleFrames(const uint8_t *rbuf, uint16_t n);  // байты из порта -> фреймер
  void rxFailed(void);                                   // неудачное чтение порта
  void tick(void);  // диспетчеризация ISR + keepalive (каждое 5-е обращение)

  ComPort &link;  // транспорт: read() для runRx, write() для ядра команды
  Thread rx;      // поток приёма

  ReqTable req;          // таблицы записей ожидания

  // --- фреймер RX (было локальным состоянием RX-потока оригинала) ---
  enum {                  // состояния автомата сборки кадров
    FRAMER_SCAN = 0,      // скан: идём по потоку до первого ':'
    FRAMER_GOT_MARK = 1,  // ':' был последним байтом буфера — ждём LEN
    FRAMER_PARTIAL = 2    // копим недостающие байты кадра в acc
  };
  uint8_t acc[512];  // накопитель (':' + LEN + часть)
  uint16_t accLen;
  int state;  // FRAMER_SCAN / FRAMER_GOT_MARK / FRAMER_PARTIAL
  int rdFail;
  int tick5;
};

#endif  // PROTOCOL_HPP
