#ifndef REQTABLE_HPP
#define REQTABLE_HPP

//=========================================================================//
// ТАБЛИЦЫ ЗАПИСЕЙ ОЖИДАНИЯ (ReqTable.hpp / class ReqTable)                 //
//=========================================================================//
// REQ_REC — ключевое понятие DLL: одна запись = один отправленный запрос,
// по которому RX-поток кладёт ответ, а ядро команды его дожидается.
// Жизненный цикл записи (кто что с ней делает):
//   markPending ........... пометить «в полёте»      (Protocol::markPending, ядро команды)
//   Protocol::onFrame / onSdoReadSegment ... положить ответ (приём)
//   Protocol::cancelRequest ........... сбросить      (отмена)
//   Protocol::checkResponse ........... выбрать результат (один вызов = один шаг)
// Таблицы записей — class ReqTable ниже: pdo (node-классы) и sdo (COB-ID-каналы);
// реализация — ReqTable.cpp.

#include <stdint.h>
#include <vector>
#include "ProtocolDefs.hpp"  // DEV_EMPTY

// Запись ожидания ответа (24 байта).
//
//   свободна: flag=REC_FREE, status=DEV_EMPTY, buf=NULL
//        │  markPending: flag=REC_PENDING, t0=GetTickCount()          (Protocol.cpp)
//        ▼
//   в полёте: flag=REC_PENDING ◄────── RX-поток: Protocol::onFrame / onSdoReadSegment
//        │           │   status = p[3] кадра; при данных ещё
//        │           │     buf=malloc(len), len=N, status=0
//        │           │     ('(' — только статус; сегменты — buf или .seg-файл)
//        │           └─ Protocol::cancelRequest: free(buf), len=0,
//        │              status=0xFF, t0=0, flag=0
//        ▼
//   выборка результата: Protocol::checkResponse, один вызов = один шаг:
//     status=0xFF: t0+timeout не истёк → CPM_Wait; истёк → сброс → CPM_Timeout
//     status='(' : окно не истёк → status=0xFF и CPM_Processing (вызывающий
//                  шлёт cancelRequest, потом продолжает опрос); истёк →
//                  CPM_Timeout, кроме записей pdo у переполнения счётчика:
//                  там ещё CPM_Processing, и '(' не сбрасывается
//                  (protocol.md §8 п.15)
//     прочий     : *pStatus=status, *pLen=len, pData ← buf;
//                  free(buf), сброс → CPM_NoError
//
// Буфер buf всегда меньше REC_BUF_MAX (0x400) байт — сегментированный приём
// больших ответов (total >= REC_BUF_MAX) идёт через временный .seg-файл.
// Состояние записи закрыто: поля меняются только методами ниже, каждый
// повторяет ровно одну операцию бывшего прямого обращения (flag/t0/status/buf).
// Кто и когда вызывает какой — в таблице жизненного цикла выше.
struct RequestRecord {
  RequestRecord() {
    reset();
  }

  // «Свободна»: flag=REC_FREE, t0=0, status=DEV_EMPTY, буфер освобождён.
  void reset(void) {
    flag_ = REC_FREE;
    t0_ = 0;
    status_ = DEV_EMPTY;
    buf.clear();
    buf.shrink_to_fit();  // вернуть память, как раньше делал free()
  }

  // --- ожидание ---
  bool isPending(void) const {
    return flag_ == REC_PENDING;
  }
  // «В полёте»: взвести и запомнить момент отправки (GetTickCount у вызывающего).
  void markPending(uint32_t now) {
    flag_ = REC_PENDING;
    t0_ = now;
  }
  // Окно таймаута ещё активно: now <= t0 + timeout (32-битная арифметика —
  // переполнение счётчика даёт тот же квирк, что и в оригинале).
  bool withinWindow(uint32_t now, uint32_t timeout) const {
    return now <= t0_ + timeout;
  }

  // --- статус (DEV_EMPTY — ответа нет; DEV_PROCESSING — устройство занято) ---
  uint8_t status(void) const {
    return status_;
  }
  void setStatus(uint8_t st) {
    status_ = st;
  }

  // --- данные ответа (всегда < REC_BUF_MAX; большие ответы — через .seg-файл) ---
  void dropData(void) {
    buf.clear();
    buf.shrink_to_fit();
  }
  void reserveData(size_t n) {
    buf.reserve(n);
  }
  void assignData(const uint8_t *first, size_t n) {
    buf.assign(first, first + n);
  }
  void appendData(const uint8_t *first, size_t n) {
    buf.insert(buf.end(), first, first + n);
  }
  bool hasData(void) const {
    return !buf.empty();
  }
  size_t dataLen(void) const {
    return buf.size();
  }
  const uint8_t *data(void) const {
    return buf.data();
  }

 private:
  uint32_t flag_;
  uint32_t t0_;    // GetTickCount() момента отправки
  uint8_t status_;
  std::vector<uint8_t> buf;  // буфер данных (malloc), < REC_BUF_MAX
};       // ориг.: g_pdo @0x180434570 [8][42][128], g_sdo @0x180014DB0 [8][11][2047]

// Размеры плоских таблиц записей. В оригинале таблицы были [8][42][128] и
// [8][11][2047] — по слоту; здесь по одной таблице на контекст.
inline constexpr int PDO_REC_COUNT = 0x4B * 128;  // покрытие формулы pdo: cmd до 0x49 при id до 0xFF (9600 записей)
inline constexpr int SDO_REC_COUNT = 11 * 2047;   // каналы 0x30..0x3A × COB-ID до 0x7FF (22 517 записей)

// Таблицы записей ожидания RequestRecord — состояние «что мы ждём от устройства».
// Индексация — плоские формулы оригинала (см. RequestRecord):
//   pdo: [0x4B][128] — формула cmd*128+id; в оригинале [8][42][128], но
//        формула применялась К ЛЮБЫМ классам (cancelRequest сбрасывает «по
//        формуле g_pdo»), так что индексы до 0x49*128+0xFF приходились на
//        чужие слоты и были аллоцированы; после сжатия слотов пространство
//        сделано плоским и накрывает весь диапазон формулы (9600 записей).
//   sdo: [11][2047] — каналы 0x30..0x3A × COB-ID (2047 = 0x7FF, максимум
//        11-битного CAN-идентификатора).
// Границ id нет и в оригинале: id усекается до &0xFFFF, но строк меньше
// (128/2047), поэтому id сверх числа строк попадёт в запись соседнего
// класса — поведение сохранено как есть.
class ReqTable {
 public:
  ReqTable();   // calloc обеих таблиц + инициализация «свободна» (ориг. CtxCreate)
  ~ReqTable();  // освобождает только таблицы, НЕ buf записей (квирк оригинала)

  RequestRecord *pdo(uint16_t cmd, uint16_t id);  // формула cmd*128+id
  RequestRecord *sdo(uint16_t cmd, uint16_t id);  // формула 2047*(cmd-0x30)+id

  bool isPending(uint16_t cmd, uint16_t id) const;

  /// @brief Сбросить все node-записи (классы 1..42) для node
  /// @param node - номер узла.
  void resetNode(uint8_t node);

  /// @brief Полный сброс обеих таблиц — бывший цикл I7565CPM_ShutdownMaster.
  void resetAll();

 private:
  std::vector<RequestRecord> pdoTable;
  std::vector<RequestRecord> sdoTable;
};

#endif  // REQTABLE_HPP
