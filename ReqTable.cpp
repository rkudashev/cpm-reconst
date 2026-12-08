//=========================================================================//
// ТАБЛИЦЫ ЗАПИСЕЙ ОЖИДАНИЯ (реализация)                                    //
//=========================================================================//

#include "ReqTable.hpp"

#include <stdlib.h>  // calloc/free

ReqTable::ReqTable()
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

ReqTable::~ReqTable() {
  // [оригинал CtxDestroy] буферы записей здесь не освобождаются —
  // только таблицы (квирк: уничтожение контекста без Shutdown теряет
  // непринятые buf — поведение оригинала).
  free(pdoTbl);
  free(sdoTbl);
}

bool ReqTable::ok(void) const {
  return pdoTbl != NULL && sdoTbl != NULL;
}

REQ_REC *ReqTable::pdo(uint16_t cmd, uint16_t id) {
  return &pdoTbl[cmd * 128 + (id & 0xFFFF)];
}

REQ_REC *ReqTable::sdo(uint16_t cmd, uint16_t id) {
  return &sdoTbl[2047 * (cmd - 0x30) + (id & 0xFFFF)];
}

// Полный сброс обеих таблиц — бывший цикл I7565CPM_ShutdownMaster.
void ReqTable::resetAll(void) {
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
