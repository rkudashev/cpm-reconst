#ifndef REQTABLE_HPP
#define REQTABLE_HPP

//=========================================================================//
// ТАБЛИЦЫ ЗАПИСЕЙ ОЖИДАНИЯ (ReqTable.hpp / class ReqTable)                 //
//=========================================================================//
// REQ_REC — ключевое понятие DLL: одна запись = один отправленный запрос,
// по которому RX-поток кладёт ответ, а ядро команды его дожидается.
// Жизненный цикл записи (кто что с ней делает):
//   markPending ........... пометить «в полёте»      (Protocol.hpp, ядро команды)
//   Protocol::onFrame / onSdoReadSegment ... положить ответ (приём)
//   Protocol::cancelRequest ........... сбросить      (отмена)
//   Protocol::checkResponse ........... выбрать результат (один вызов = один шаг)
// Таблицы записей — class ReqTable ниже: pdo (node-классы) и sdo (COB-ID-каналы).

#include <stdint.h>
#include <stdlib.h>          // calloc/free
#include "ProtocolDefs.hpp"  // DEV_EMPTY

#pragma pack(push, 1)

// Запись ожидания ответа (24 байта).
//
//   свободна: flag=REC_FREE, status=DEV_EMPTY, buf=NULL
//        │  markPending: flag=REC_PENDING, t0=GetTickCount()          (Protocol.hpp)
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
//     status='(' : → CPM_Processing (вызывающий шлёт cancelRequest, потом
//                  продолжает опрос)
//     прочий     : *pStatus=status, *pLen=len, pData ← buf;
//                  free(buf), сброс → CPM_NoError
//
// Буфер buf всегда меньше REC_BUF_MAX (0x400) байт — сегментированный приём
// больших ответов (total >= REC_BUF_MAX) идёт через временный .seg-файл.
typedef struct {
  uint32_t flag;
  uint32_t t0;   // GetTickCount() момента отправки
  uint32_t len;  // длина принятых данных
  uint8_t status;
  uint8_t unused[3];
  uint8_t *buf;  // буфер данных (malloc), < REC_BUF_MAX
} REQ_REC;       // ориг.: g_pdo @0x180434570 [8][42][128], g_sdo @0x180014DB0 [8][11][2047]

#pragma pack(pop)

// Размеры плоских таблиц записей. В оригинале таблицы были [8][42][128] и
// [8][11][2047] — по слоту; здесь по одной таблице на контекст.
inline constexpr int PDO_REC_COUNT =
    0x4B * 128;  // покрытие формулы pdo: cmd до 0x49 при id до 0xFF (9600 записей)
inline constexpr int SDO_REC_COUNT =
    11 * 2047;  // каналы 0x30..0x3A × COB-ID до 0x7FF (22 517 записей)

// Таблицы записей ожидания REQ_REC — состояние «что мы ждём от устройства».
// Индексация — плоские формулы оригинала (см. REQ_REC):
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
  ReqTable()
      : pdoTbl((REQ_REC *)calloc(PDO_REC_COUNT, sizeof(REQ_REC))),
        sdoTbl((REQ_REC *)calloc(SDO_REC_COUNT, sizeof(REQ_REC))) {
    // [оригинал CtxCreate] у свободной записи flag=0, status=DEV_EMPTY
    // (0xFF), buf=NULL; остальные поля — нули от calloc.
    for (int c = 0; pdoTbl && c < PDO_REC_COUNT; c++) {
      pdoTbl[c].flag = REC_FREE;
      pdoTbl[c].status = DEV_EMPTY;
      pdoTbl[c].buf = NULL;
    }
    for (int c = 0; sdoTbl && c < SDO_REC_COUNT; c++) {
      sdoTbl[c].flag = REC_FREE;
      sdoTbl[c].status = DEV_EMPTY;
      sdoTbl[c].buf = NULL;
    }
  }
  ~ReqTable() {
    // [оригинал CtxDestroy] буферы записей здесь не освобождаются —
    // только таблицы (квирк: уничтожение контекста без Shutdown теряет
    // непринятые buf — поведение оригинала).
    free(pdoTbl);
    free(sdoTbl);
  }

  bool ok(void) const {
    return pdoTbl != NULL && sdoTbl != NULL;
  }

  REQ_REC *pdo(uint16_t cmd, uint16_t id) {
    return &pdoTbl[cmd * 128 + (id & 0xFFFF)];
  }
  REQ_REC *sdo(uint16_t cmd, uint16_t id) {
    return &sdoTbl[2047 * (cmd - 0x30) + (id & 0xFFFF)];
  }

  // Полный сброс обеих таблиц — бывший цикл I7565CPM_ShutdownMaster.
  void resetAll(void) {
    for (int c = 0; c < PDO_REC_COUNT; c++) {
      REQ_REC *r = &pdoTbl[c];
      r->flag = REC_FREE;
      r->status = DEV_EMPTY;
      r->len = 0;

      if (r->buf) {
        free(r->buf);
        r->buf = NULL;
      }
    }

    for (int c = 0; c < SDO_REC_COUNT; c++) {
      REQ_REC *r = &sdoTbl[c];
      r->flag = REC_FREE;
      r->status = DEV_EMPTY;
      r->len = 0;

      if (r->buf) {
        free(r->buf);
        r->buf = NULL;
      }
    }
  }

 private:
  REQ_REC *pdoTbl;
  REQ_REC *sdoTbl;
};

#endif  // REQTABLE_HPP
