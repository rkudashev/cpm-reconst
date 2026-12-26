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

void ReqTable::resetAll() {
  for (int c = 0; c < PDO_REC_COUNT; c++) {
    pdoTable[c].reset();
  }

  for (int c = 0; c < SDO_REC_COUNT; c++) {
    sdoTable[c].reset();
  }
}
