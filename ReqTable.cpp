//=========================================================================//
// ТАБЛИЦЫ ЗАПИСЕЙ ОЖИДАНИЯ (реализация)                                    //
//=========================================================================//

#include "ReqTable.hpp"

#include <stdlib.h>  // calloc/free

ReqTable::ReqTable() :  pdoTable((RequestRecord *)calloc(PDO_REC_COUNT, sizeof(RequestRecord))), 
                        sdoTable((RequestRecord *)calloc(SDO_REC_COUNT, sizeof(RequestRecord))) {
  // [оригинал CtxCreate] у свободной записи flag=0, status=DEV_EMPTY
  // (0xFF), buf=NULL; остальные поля — нули от calloc.
  for (int c = 0; pdoTable && c < PDO_REC_COUNT; c++) {
    pdoTable[c].flag = REC_FREE;
    pdoTable[c].status = DEV_EMPTY;
    pdoTable[c].buf = NULL;
  }
  for (int c = 0; sdoTable && c < SDO_REC_COUNT; c++) {
    sdoTable[c].flag = REC_FREE;
    sdoTable[c].status = DEV_EMPTY;
    sdoTable[c].buf = NULL;
  }
}

ReqTable::~ReqTable() {
  // [оригинал CtxDestroy] буферы записей здесь не освобождаются —
  // только таблицы (квирк: уничтожение контекста без Shutdown теряет
  // непринятые buf — поведение оригинала).
  free(pdoTable);
  free(sdoTable);
}

bool ReqTable::ok(void) const {
  return pdoTable != NULL && sdoTable != NULL;
}

RequestRecord *ReqTable::pdo(uint16_t cmd, uint16_t id) {
  return &pdoTable[cmd * 128 + (id & 0xFFFF)];
}

RequestRecord *ReqTable::sdo(uint16_t cmd, uint16_t id) {
  return &sdoTable[2047 * (cmd - 0x30) + (id & 0xFFFF)];
}

// Полный сброс обеих таблиц — бывший цикл I7565CPM_ShutdownMaster.
void ReqTable::resetAll(void) {
  for (int c = 0; c < PDO_REC_COUNT; c++) {
    RequestRecord *r = &pdoTable[c];
    r->flag = REC_FREE;
    r->status = DEV_EMPTY;
    r->len = 0;

    if (r->buf) {
      free(r->buf);
      r->buf = NULL;
    }
  }

  for (int c = 0; c < SDO_REC_COUNT; c++) {
    RequestRecord *r = &sdoTable[c];
    r->flag = REC_FREE;
    r->status = DEV_EMPTY;
    r->len = 0;

    if (r->buf) {
      free(r->buf);
      r->buf = NULL;
    }
  }
}
