//=========================================================================//
// СЛОВАРЬ ПРОТОКОЛА (реализация)                                           //
//=========================================================================//
// Определения хелперов из ProtocolDefs.hpp: диапазоны классов, порядок
// байтов и конструктор WaitMode. Тела вынесены из заголовка, чтобы .hpp
// оставался чистым словарём (константы + контракты).

#include "ProtocolDefs.hpp"

//-------------------------------------------------------------------------
// Диапазоны классов (границы веток checkResponse / RX-диспетчера)
//-------------------------------------------------------------------------
bool isPdoClass(uint16_t cmd) {
  return (uint16_t)(cmd - 1) < 0x2A;
}  // 1..0x2A

bool isSdoChannel(uint16_t cmd) {
  return (uint16_t)(cmd - 0x30) < 0x0B;
}  // 0x30..0x3A

//-------------------------------------------------------------------------
// Таблица команд: код класса -> id в кадре команды. Значения idBytes —
// те, что каждый экспорт передавал явно в cmdVoid/cmdData. Классы без
// строк в таблице через ядро команды не идут (0x03 Shutdown и 0x41/0x42 —
// кадры строятся вручную, 0x40 — входящее событие).
//-------------------------------------------------------------------------
static const CommandClass COMMANDS[] = {
    {CMD_INIT_MASTER, 1},          {CMD_GET_FIRMWARE_VER, 0},   {CMD_SET_MASTER_MODE, 0},
    {CMD_GET_MASTER_MODE, 0},      {CMD_SCAN_NODE, 0},          {CMD_GET_NODE_LIST, 0},
    {CMD_ADD_NODE, 1},             {CMD_REMOVE_NODE, 1},        {CMD_NMT_GUARDING, 1},
    {CMD_NMT_HEARTBEAT, 1},        {CMD_NMT_CHANGE_STATE, 1},   {CMD_NMT_GET_STATE, 1},
    {CMD_SDO_READ, 1},             {CMD_SDO_WRITE, 1},          {CMD_SDO_ABORT, 1},
    {CMD_INSTALL_PDO, 1},          {CMD_REMOVE_PDO, 1},         {CMD_GET_RX_PDO_ID, 1},
    {CMD_GET_TX_PDO_ID, 1},        {CMD_CHANGE_SYNC_ID, 1},     {CMD_CHANGE_EMCY_ID, 1},
    {CMD_GET_SYNC_ID, 1},          {CMD_GET_EMCY_ID, 1},        {CMD_READ_LAST_EMCY, 1},
    {CMD_INSTALL_PDO_LIST, 1},     {CMD_REMOVE_PDO_LIST, 1},    {CMD_SET_SYNC_LIST, 1},
    {CMD_SET_EMCY_LIST, 1},        {CMD_GET_CYCLIC_SYNC, 0},    {CMD_SET_PDO_POLLING, 0},
    {CMD_GET_MULTI_PDO, 0},        {CMD_GET_CAN_STATUS, 1},     {CMD_REMOVE_RESET_NODE, 1},
    {CMD_DELAY_RESP_TIMEOUT, 1},
    {CMD_PDO_WRITE, 2},            {CMD_PDO_REMOTE, 2},         {CMD_CHANGE_PDO_ID, 0},
    {CMD_DYNAMIC_PDO, 1},          // кадр: txId = node, запись: COB-ID
    {CMD_PDO_USE_ENTRY, 2},        {CMD_PDO_TX_TYPE, 2},        {CMD_PDO_EVENT_TIMER, 2},
    {CMD_GET_PDO_MAP_INFO, 2},     {CMD_GET_PDO_LAST_DATA, 2},  {CMD_SEND_SYNC_MSG, 0},
    {CMD_PDO_INHIBIT_TIME, 2},
    {CMD_MASTER_BOOTUP, 0},
};

Command::Command(uint8_t c) : code(c) {
}

Command::operator uint8_t() const {
  return code;
}

bool Command::isPdoClass() const {
  return ::isPdoClass(code);
}

bool Command::isSdoChannel() const {
  return ::isSdoChannel(code);
}

bool Command::isEventClass() const {
  return (uint16_t)(code - 0x40) < 9;
}

int Command::idBytes() const {
  for (const CommandClass &c : COMMANDS)
    if (c.code == code)
      return c.idBytes;
  return 0;  // класс вне таблицы — id в кадре нет
}

//-------------------------------------------------------------------------
// Режим ожидания завершения команды
//-------------------------------------------------------------------------
WaitMode::WaitMode(uint8_t b) : v(b) {
}

WaitMode::operator uint8_t() const {
  return v;
}

//-------------------------------------------------------------------------
// Порядок байтов: поля кадров little-endian (в ответах SDO-чтения индекс
// идёт big-endian, но его читают напрямую байтами, не этими хелперами).
//-------------------------------------------------------------------------
void put_le16(uint8_t *p, int off, uint16_t v) {
  p[off] = (uint8_t)v;
  p[off + 1] = (uint8_t)(v >> 8);
}

void put_le32(uint8_t *p, int off, uint32_t v) {
  p[off] = (uint8_t)v;
  p[off + 1] = (uint8_t)(v >> 8);
  p[off + 2] = (uint8_t)(v >> 16);
  p[off + 3] = (uint8_t)(v >> 24);
}

uint16_t get_le16(const uint8_t *p, int off) {
  return (uint16_t)(p[off] | (p[off + 1] << 8));
}

uint32_t get_le32(const uint8_t *p, int off) {
  return (uint32_t)p[off] | ((uint32_t)p[off + 1] << 8) | ((uint32_t)p[off + 2] << 16) | ((uint32_t)p[off + 3] << 24);
}
