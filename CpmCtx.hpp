#ifndef CPMCTX_HPP
#define CPMCTX_HPP

//=========================================================================//
// СЕАНС МАСТЕРА (CpmCtx.hpp / struct CPM_CTX)                             //
//=========================================================================//
// Внутреннее устройство CPM_CTX (публичный I7565CPM.h знает его только как
// непрозрачный указатель). Один контекст = один COM-порт со всем состоянием
// мастера. Роли частей:
//   com    — транспорт. Принадлежит сеансу: только CPM_CTX открывает, читает
//            рукопожатие и закрывает порт; остальным доступна запись write().
//   proto  — протокол (записи ожидания, события, RX-поток). Экспортируемые
//            функции — его клиенты, поле открыто.
//   eds    — состояние EDS-конфигуратора (поток, статус, параметр). Клиент —
//            EdsConfig.cpp (сценарий I7565CPM_EDS_Load).
// Жизненный цикл — create/destroy, initMaster (открытие порта + рукопожатие
// + команда инициализации), shutdown (кадр + сброс состояния).
// Реализация — CpmCtx.cpp.

#include <stdint.h>
#include "I7565CPM.h"    // коды CPM_*
#include "ComPort.hpp"   // class ComPort
#include "Protocol.hpp"  // class Protocol
#include "Eds.hpp"       // class EdsRunner

typedef struct CPM_CTX {
  // Объявлен до proto/eds — порядок совпадает со списком инициализации; создаётся первым
  // (порт ещё не открыт). Только изнутри сеанса — остальным достен write().
  ComPort com;


 public:
  CPM_CTX();  // протокол получает транспорт этого сеанса

  // Создать/освободить контекст; create возвращает NULL, если памяти нет.
  static CPM_CTX *create(void);
  static void destroy(CPM_CTX *ctx);

  // Порт привязан (открыт), мастер может быть ещё не инициализирован.
  bool portBound(void) const;

  // Порт привязан И мастер инициализирован; вернуть node-id мастера
  // (0xFF, если нет). Общий пролог экспортов: обе проверки оригинала
  // возвращали один код CPM_MasterNotInit (7), поэтому слиты.
  bool ready(uint8_t *pNode);
  uint8_t nodeId(void) const;

  // I7565CPM_InitMaster: открыть порт (если ещё не открыт), дождаться
  // висящего запроса, рукопожатие "$00M" -> "!007565CPM", команда 0x02.
  uint16_t initMaster(uint8_t port, uint8_t node, uint8_t baudRate, uint8_t blockMode);

  // I7565CPM_ShutdownMaster: кадр {':',1,0x03}, остановка приёма и сброс.
  uint16_t shutdown(void);

  // Установить таймаут функций (I7565CPM_SetFunctionTimeout): порт должен
  // быть привязан, мастер — инициализирован, иначе вызов без эффекта.
  void setFuncTimeout(uint32_t ms);

  // Записать кадр в порт как есть (39/38 при ошибке) — для команд без записи
  // ожидания (PDOWrite_Fast, PDORemote_Fast) и ответов slave-режима.
  uint16_t write(uint16_t len, const uint8_t *frame);

  Protocol proto;    // протокол: клиенты — экспортируемые функции
  EdsRunner eds;     // EDS-конфигурирование: поток, статус, параметр

 private:
  // ASCII-рукопожатие: "$00M\0" -> ответ, начинающийся с "!007565CPM";
  // 0 либо CPM_ComPortErr.
  uint16_t handshake(void);

} CPM_CTX;

// Сценарий I7565CPM_EDS_Load без проверки готовности (её делает экспорт).
// Реализация — EdsConfig.cpp.
uint16_t EdsLoad(CPM_CTX *ctx, uint8_t node, char *filePath, uint16_t delayTime, uint16_t resTimeout,
                 uint8_t blockMode);

#endif  // CPMCTX_HPP
