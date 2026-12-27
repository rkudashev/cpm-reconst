#include "ReqTable.hpp"


ReqTable::ReqTable() :  pdoTable(PDO_REC_COUNT), 
                        sdoTable(SDO_REC_COUNT) {

}

ReqTable::~ReqTable() {

}

RequestRecord *ReqTable::pdo(uint16_t cmd, uint16_t id) {
  return &pdoTable[cmd * 128 + (id & 0xFFFF)];
}

RequestRecord *ReqTable::sdo(uint16_t cmd, uint16_t id) {
  return &sdoTable[2047 * (cmd - 0x30) + (id & 0xFFFF)];
}

bool ReqTable::isPending(uint16_t cmd, uint16_t id) const {
  const RequestRecord *r = isSdoChannel(cmd) ? &sdoTable[2047 * (cmd - 0x30) + (id & 0xFFFF)]
                                             : &pdoTable[cmd * 128 + (id & 0xFFFF)];
  return r->flag == REC_PENDING;
}

void ReqTable::resetNode(uint8_t node) {
  for (int c = 0; c < 42; c++) {
    pdoTable[c * 128 + node].reset();
  }
}

void ReqTable::resetAll() {
  for (int c = 0; c < PDO_REC_COUNT; c++) {
    pdoTable[c].reset();
  }

  for (int c = 0; c < SDO_REC_COUNT; c++) {
    sdoTable[c].reset();
  }
}
