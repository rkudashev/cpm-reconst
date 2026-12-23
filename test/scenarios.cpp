// scenarios.cpp — матрица сценариев дифференциального тестирования.
//
// Каждый сценарий работает в своём процессе (чистое состояние DLL) и
// протоколирует в api.log коды возврата и выходные буферы. Трафик
// протоколирует каркас в dev.log. compare.py сравнивает пары логов,
// фильтруя keep-alive {3a 01 40}.
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "harness.h"

#define PORT 1
#define TMO g_api.SetFunctionTimeout(PORT, 400)  // ускорить сценарии таймаута

//---------------------------------------------------------------------------//
// Хелперы логирования
//---------------------------------------------------------------------------//

static void InitPort(BYTE node) {
  WORD r = g_api.InitMaster(PORT, node, 3, 1);
  ApiLog("InitMaster(%d, node=%d, baud=3, block=1) -> %d", PORT, node, r);
}

static void Shutdown(void) {
  WORD r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// S1. init: рукопожатие, инициализация, базовые запросы
//---------------------------------------------------------------------------//
static void sc_init() {
  WORD r, ver;
  BYTE mode = 0;
  ver = 0;

  r = g_api.GetVersion();
  ApiLog("GetVersion() -> %d", r);

  InitPort(0);
  InitPort(0);  // повторный вызов — ранний выход, без TX

  r = g_api.GetFirmwareVersion(PORT, &ver, 1);
  ApiLog("GetFirmwareVersion -> %d ver=0x%04x", r, ver);

  r = g_api.GetMasterMode(PORT, &mode, 1);
  ApiLog("GetMasterMode -> %d mode=%d", r, mode);

  r = g_api.SetMasterMode(PORT, 1, 1);
  ApiLog("SetMasterMode(1) -> %d", r);

  r = g_api.GetMasterMode(PORT, &mode, 1);
  ApiLog("GetMasterMode -> %d mode=%d", r, mode);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S2. sdo_rw: экспедиционые чтения (4/1 Б), abort, запись, abort-передача
//---------------------------------------------------------------------------//
static void sc_sdo_rw() {
  WORD r, rlen16;
  DWORD rdlen, tdlen;
  BYTE buf[1100];
  BYTE wdata[4] = {0xDE, 0xAD, 0xBE, 0xEF};

  InitPort(0);
  TMO;

  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
  ApiLog("SDOReadData(0x0A00,1) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x1017, 0, &rdlen, buf, 1);
  ApiLog("SDOReadData(0x1017,0) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x2000, 1, &rdlen, buf, 1);  // abort от устройства
  ApiLog("SDOReadData(0x2000,1) abort -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  rdlen = 0xAAAA;
  rlen16 = 0xAAAA;
  memset(buf, 0xCC, sizeof(buf));
  tdlen = 4;
  r = g_api.SDOWriteData(PORT, 5, 0x1010, 3, tdlen, wdata, &rlen16, buf, 1);
  ApiLog("SDOWriteData(0x1010,3,4B) -> %d RDLen=%u RData=[%s]", r, rlen16, HexStr(buf, rlen16 != 0xAAAA && rlen16 ? rlen16 : 0));

  r = g_api.SDOAbortTransmit(PORT, 5, 0x1010, 3, 0x06090002, 1);
  ApiLog("SDOAbortTransmit -> %d", r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S3. sdo_processing: статус '(' + cancel + данные; non-block с повторным опросом
//---------------------------------------------------------------------------//
static void sc_sdo_processing() {
  WORD r;
  DWORD rdlen;
  BYTE buf[1100];

  InitPort(0);
  TMO;

  g_cfg.processing[0x10] = true;  // первый 0x10 -> '('
  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
  ApiLog("SDOReadData after'(' -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 0);  // non-block
  ApiLog("SDOReadData(block=0) -> %d RDLen=%u", r, rdlen);
  Sleep(200);
  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);  // дослов принятых
  ApiLog("SDOReadData(block=1 after) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  Shutdown();
}

//---------------------------------------------------------------------------//
// S4. sdo_timeout: устройство молчит -> CPM_Timeout; поздняя '(' после
//     закрытия окна таймаута [protocol.md §8 п.15] (тики — виртуальные)
//---------------------------------------------------------------------------//
static void sc_sdo_timeout() {
  WORD r;
  DWORD rdlen;
  BYTE st, cnt, buf[1100];
  WORD ids[16];

  InitPort(0);
  TMO;
  g_cfg.silent[0x10] = true;
  g_cfg.silent[0x15] = true;
  g_cfg.silent[0x38] = true;

  rdlen = 0;
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
  ApiLog("SDOReadData silent -> %d RDLen=%u", r, rdlen);

  cnt = 0xAA;
  r = g_api.GetRxPDOID(PORT, 5, &cnt, ids, 1);
  ApiLog("GetRxPDOID silent -> %d cnt=%d", r, cnt);

  cnt = 0xAA;
  st = 0xAA;  // не оставляем мусор стека в логе
  r = g_api.GetPDOLastData(PORT, 0x185, &cnt, &st, buf, 1);
  ApiLog("GetPDOLastData silent -> %d isNew=%d dlen=%d", r, cnt, st);

  // Поздняя '(': кадр-статус '(' приходит, когда окно таймаута записи (400 мс,
  // TMO) уже закрылось — non-block, между отправкой и опросом никто не ждёт.
  // Тики DLL задаются явно (TestTickSet): t0 — в момент отправки запроса.
  {
    static BYTE lateParen[] = {0xA4, 0x00, 0x00, 0x28};  // статус 0x24|0x80, id 0
    WORD cobs[1] = {0x185};
    BYTE isnew[1] = {0}, dlen[1] = {0}, data[8] = {0};

    g_cfg.silent[0x24] = true;  // запрос 0x24 остаётся без ответа
    g_cfg.triggerCls = 0x31;    // поздняя '(' уходит перед ответом на PDORemote_Fast

    // а) обычные тики: окно закрыто -> CPM_Timeout, без отмены
    TestTickSet(0x00100000);
    r = g_api.GetMultiPDOData(PORT, 1, cobs, isnew, dlen, data, 0);
    ApiLog("GetMultiPDOData nb -> %d", r);
    TestTickSet(0x00100000 + 2000);
    TestQueueEvent(lateParen, sizeof(lateParen));
    r = g_api.PDORemote_Fast(PORT, 0x185);  // триггер
    ApiLog("PDORemote_Fast trigger -> %d", r);
    r = g_api.GetMultiPDOData(PORT, 1, cobs, isnew, dlen, data, 0);
    ApiLog("GetMultiPDOData late'(' nb -> %d", r);

    // б) t0+timeout не влезает в u32: окно считается закрытым, но счётчик — в
    //    последних timeout мс перед переполнением -> оригинал отвечает
    //    CPM_Processing и НЕ сбрасывает '(' — пока окно не пройдено
    TestTickSet(0xFFFFFF00);  // t0: t0+400 -> 0x290
    r = g_api.GetMultiPDOData(PORT, 1, cobs, isnew, dlen, data, 0);
    ApiLog("GetMultiPDOData nb -> %d", r);
    TestTickSet(0xFFFFFFA0);  // > 0x290; 0xFFFFFFFF-now = 95 <= 400
    TestQueueEvent(lateParen, sizeof(lateParen));
    r = g_api.PDORemote_Fast(PORT, 0x185);
    ApiLog("PDORemote_Fast trigger -> %d", r);
    r = g_api.GetMultiPDOData(PORT, 1, cobs, isnew, dlen, data, 0);
    ApiLog("GetMultiPDOData late'(' wrap nb -> %d", r);
    r = g_api.GetMultiPDOData(PORT, 1, cobs, isnew, dlen, data, 0);
    ApiLog("GetMultiPDOData late'(' wrap nb -> %d", r);
    TestTickSet(0x1000);  // после переполнения: окно закрыто
    r = g_api.GetMultiPDOData(PORT, 1, cobs, isnew, dlen, data, 0);
    ApiLog("GetMultiPDOData late'(' wrap nb -> %d", r);
    TestTickReal();

    g_cfg.triggerCls = -1;
    g_cfg.silent[0x24] = false;
  }

  Shutdown();
}

//---------------------------------------------------------------------------//
// S5. seg_read: сегментированное чтение 3000 Б + SDOReadFile (+ запуск стека)
//---------------------------------------------------------------------------//
static void sc_seg_read() {
  WORD r;
  DWORD rdlen;
  BYTE buf[4096];

  InitPort(0);
  g_api.SetFunctionTimeout(PORT, 1500);

  // «прогрев» стека: data[0] сегментного вызова остаётся от предыдущего (0x43)
  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
  ApiLog("SDOReadData warmup -> %d RDLen=%u", r, rdlen);

  rdlen = 0xAAAA;
  r = g_api.SDOReadData(PORT, 5, 0x2100, 2, &rdlen, buf, 1);  // 3000 Б -> .seg файл
  ApiLog("SDOReadData(0x2100,2) seg -> %d RDLen=%u", r, rdlen);

  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 3000, &rdlen, buf);
  ApiLog("SDOReadFile(0,3000) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  rdlen = 0;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 2990, 100, &rdlen, buf);
  ApiLog("SDOReadFile(2990,100) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

  rdlen = 0;
  r = g_api.SDOReadFile(PORT, 5, 0x2222, 1, 0, 100, &rdlen, buf);  // нет файла
  ApiLog("SDOReadFile(missing) -> %d RDLen=%u", r, rdlen);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S6. pdo_fast: PDOWrite / PDOWrite_Fast (свап Offset/DLen [№2]) / PDORemote
//---------------------------------------------------------------------------//
static void sc_pdo_fast() {
  WORD r, dlen;
  BYTE buf[1100];
  BYTE data[4] = {0x11, 0x22, 0x33, 0x44};
  BYTE fdata[4] = {0x55, 0x66, 0x77, 0x88};

  InitPort(0);
  TMO;

  r = g_api.PDOWrite(PORT, 0x185, 2, 4, data, 1);
  ApiLog("PDOWrite(0x185,off=2,4B) -> %d", r);

  r = g_api.PDOWrite_Fast(PORT, 0x185, 2, 4, fdata);  // [№2] DLen/Offset в кадре
  ApiLog("PDOWrite_Fast(0x185,off=2,4B) -> %d", r);

  dlen = 0xAA;
  memset(buf, 0, sizeof(buf));
  r = g_api.PDORemote(PORT, 0x185, (BYTE *)&dlen, buf, 1);
  ApiLog("PDORemote(0x185) -> %d DLen=%u Data=[%s]", r, dlen, HexStr(buf, dlen != 0xAA && dlen ? dlen : 0));

  r = g_api.PDORemote_Fast(PORT, 0x185);
  ApiLog("PDORemote_Fast(0x185) -> %d", r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S7. pdo_info: GetPDOMapInfo [№1], GetPDOLastData, GetMultiPDOData [№3],
//     SetPDORemotePolling, GetRx/TxPDOID
//---------------------------------------------------------------------------//
static void sc_pdo_info() {
  WORD r, pdono, evt, ids[16];
  BYTE rxtx, txtype, entrycnt, cnt, isnew[32], dlen[32], data[512];
  DWORD map[8];
  WORD cobs[3] = {0x185, 0x205, 0x385};
  int i;

  InitPort(0);
  TMO;

  pdono = 0xAA;
  rxtx = 0xAA;
  txtype = 0xAA;
  evt = 0xAAAA;
  entrycnt = 0xAA;
  memset(map, 0xBB, sizeof(map));
  r = g_api.GetPDOMapInfo(PORT, 0x185, &pdono, &rxtx, &txtype, &evt, &entrycnt, map, 1);
  ApiLog("GetPDOMapInfo(0x185) -> %d PDONo=%d RxTx=%d TxType=%d ET=%d Cnt=%d Map=[%s]", r, pdono, rxtx, txtype, evt, entrycnt,
         HexStr((BYTE *)map, entrycnt != 0xAA && entrycnt ? entrycnt * 4 : 0));  // [№1] таймаут

  isnew[0] = 0xAA;
  dlen[0] = 0xAA;
  memset(data, 0xCC, sizeof(data));
  r = g_api.GetPDOLastData(PORT, 0x185, &isnew[0], &dlen[0], data, 1);
  ApiLog("GetPDOLastData(0x185) -> %d isNew=%d DLen=%u Data=[%s]", r, isnew[0], dlen[0], HexStr(data, dlen[0] != 0xAA && dlen[0] ? dlen[0] : 0));

  isnew[0] = 0xAA;
  dlen[0] = 0xAA;
  memset(data, 0xCC, sizeof(data));
  r = g_api.GetPDOLastData(PORT, 0x186, &isnew[0], &dlen[0], data, 1);  // нет данных (FF)
  ApiLog("GetPDOLastData(0x186 empty) -> %d isNew=%d DLen=%u", r, isnew[0], dlen[0]);

  memset(isnew, 0xAA, sizeof(isnew));
  memset(dlen, 0xAA, sizeof(dlen));
  memset(data, 0xCC, sizeof(data));
  r = g_api.GetMultiPDOData(PORT, 3, cobs, isnew, dlen, data, 1);
  ApiLog("GetMultiPDOData(3) -> %d isNew=[%d %d %d] dlen=[%d %d %d] Data=[%s]", r, isnew[0], isnew[1], isnew[2], dlen[0], dlen[1], dlen[2],
         HexStr(data, r == 0 ? 4 + 5 + 6 : 0));

  r = g_api.SetPDORemotePolling(PORT, 2, cobs, 100, 1);
  ApiLog("SetPDORemotePolling(2,100ms) -> %d", r);

  cnt = 0xAA;
  memset(ids, 0xCC, sizeof(ids));
  r = g_api.GetRxPDOID(PORT, 5, &cnt, ids, 1);
  ApiLog("GetRxPDOID -> %d cnt=%d ids=[%s]", r, cnt, HexStr((BYTE *)ids, cnt != 0xAA && cnt ? cnt * 2 : 0));

  cnt = 0xAA;
  memset(ids, 0xCC, sizeof(ids));
  r = g_api.GetTxPDOID(PORT, 5, &cnt, ids, 1);
  ApiLog("GetTxPDOID -> %d cnt=%d ids=[%s]", r, cnt, HexStr((BYTE *)ids, cnt != 0xAA && cnt ? cnt * 2 : 0));

  (void)i;
  Shutdown();
}

//---------------------------------------------------------------------------//
// S8. node_mgmt: сканирование, AddNode (в т.ч. pre-check [№8]), NMT, удаление
//---------------------------------------------------------------------------//
static void sc_node_mgmt() {
  WORD r;
  BYTE list[16], state;

  InitPort(0);
  TMO;

  memset(list, 0xAA, sizeof(list));
  r = g_api.ScanNode(PORT, 1, 127, list, 1);
  ApiLog("ScanNode(1,127) -> %d list=[%s]", r, HexStr(list, 16));

  memset(list, 0xAA, sizeof(list));
  r = g_api.GetNodeList(PORT, list, 1);
  ApiLog("GetNodeList -> %d list=[%s]", r, HexStr(list, 16));

  r = g_api.AddNode(PORT, 7, 1, 50, 300, 1);
  ApiLog("AddNode(7,auto) -> %d", r);

  r = g_api.AddNode(PORT, 8, 1, 50, 300, 0);  // non-block: запрос в полёте
  ApiLog("AddNode(8,block=0) -> %d", r);
  r = g_api.AddNode(PORT, 8, 1, 50, 300, 1);  // pre-check: дождаться
  ApiLog("AddNode(8,block=1 pending) -> %d", r);

  g_cfg.addNodeProcessing = true;             // '(' без завершения
  r = g_api.AddNode(PORT, 9, 2, 50, 300, 0);  // [№8] TX + '('
  ApiLog("AddNode(9,block=0 proc) -> %d", r);
  Sleep(100);
  r = g_api.AddNode(PORT, 9, 2, 50, 300, 1);  // pre-check -> Processing -> cancel+выход
  ApiLog("AddNode(9,block=1 after'(') -> %d", r);
  r = g_api.AddNode(PORT, 9, 2, 50, 300, 1);  // догоняем досланные данные
  ApiLog("AddNode(9,block=1 final) -> %d", r);

  r = g_api.NMTChangeState(PORT, 7, 1, 1);
  ApiLog("NMTChangeState(7,op) -> %d", r);

  state = 0xAA;
  r = g_api.NMTGetState(PORT, 7, &state, 1);
  ApiLog("NMTGetState(7) -> %d state=%d", r, state);

  state = 0xAA;
  r = g_api.NMTGetState(PORT, 99, &state, 1);
  ApiLog("NMTGetState(99) -> %d state=%d", r, state);

  r = g_api.NMTGuarding(PORT, 7, 100, 3, 1);
  ApiLog("NMTGuarding(7,100,3) -> %d", r);

  r = g_api.NMTHeartbeat(PORT, 7, 200, 500, 1);
  ApiLog("NMTHeartbeat(7,200,500) -> %d", r);

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);

  r = g_api.RemoveAndResetNode(PORT, 8, 1);
  ApiLog("RemoveAndResetNode(8) -> %d", r);

  r = g_api.DelayAndResponseTimeout(PORT, 7, 50, 300, 1);
  ApiLog("DelayAndResponseTimeout(7,50,300) -> %d", r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S9. pdo_config: установка/настройка PDO и SYNC/EMCY идентификаторов
//---------------------------------------------------------------------------//
static void sc_pdo_config() {
  WORD r, cob;
  DWORD map[2] = {0x60000101, 0x60000201};

  InitPort(0);
  TMO;

  r = g_api.InstallPDO(PORT, 7, 0x185, 1, 3, 1);
  ApiLog("InstallPDO(7,0x185,tpdo,no=3) -> %d", r);
  r = g_api.RemovePDO(PORT, 7, 0x185, 0, 1);
  ApiLog("RemovePDO(7,0x185,0) -> %d", r);
  r = g_api.ChangePDOID(PORT, 0x185, 0x186, 1);
  ApiLog("ChangePDOID(0x185->0x186) -> %d", r);
  r = g_api.DynamicPDO(PORT, 7, 0x186, 0, 1, 0x60000101, 1);
  ApiLog("DynamicPDO(7,0x186,rpdo,e1) -> %d", r);
  r = g_api.PDOUseEntry(PORT, 0x186, 2, 1);
  ApiLog("PDOUseEntry(0x186,2) -> %d", r);
  r = g_api.PDOTxType(PORT, 0x186, 254, 1);
  ApiLog("PDOTxType(0x186,254) -> %d", r);
  r = g_api.PDOEventTimer(PORT, 0x186, 10, 1);
  ApiLog("PDOEventTimer(0x186,10) -> %d", r);
  r = g_api.PDOInhibitTime(PORT, 0x186, 20, 1);
  ApiLog("PDOInhibitTime(0x186,20) -> %d", r);
  r = g_api.InstallPDO_List(PORT, 7, 0x385, 0, 5, 254, 30, 2, map, 1);
  ApiLog("InstallPDO_List(7,0x385,rpdo,no=5,cnt=2) -> %d", r);
  r = g_api.RemovePDO_List(PORT, 7, 0x385, 0, 1);
  ApiLog("RemovePDO_List(7,0x385,0) -> %d", r);
  r = g_api.ChangeSYNCID(PORT, 7, 0x80, 1);
  ApiLog("ChangeSYNCID(7,0x80) -> %d", r);
  cob = 0xAAAA;
  r = g_api.GetSYNCID(PORT, 7, &cob, 1);
  ApiLog("GetSYNCID(7) -> %d cob=0x%04x", r, cob);
  r = g_api.ChangeEMCYID(PORT, 7, 0x91, 1);
  ApiLog("ChangeEMCYID(7,0x91) -> %d", r);
  cob = 0xAAAA;
  r = g_api.GetEMCYID(PORT, 7, &cob, 1);
  ApiLog("GetEMCYID(7) -> %d cob=0x%04x", r, cob);
  r = g_api.SetSYNC_List(PORT, 7, 0x82, 1);
  ApiLog("SetSYNC_List(7,0x82) -> %d", r);
  r = g_api.SetEMCY_List(PORT, 7, 0x93, 1);
  ApiLog("SetEMCY_List(7,0x93) -> %d", r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S10. sync_misc: SendSYNCMsg, GetCyclicSYNCInfo, GetCANStatus (повтор),
//      MasterSendBootupMsg [№5], установка ISR
//---------------------------------------------------------------------------//
static void sc_sync_misc() {
  WORD r, i;
  WORD cob[5];
  WORD tmo[5];
  DWORD tms[5];
  BYTE st[4];

  InitPort(0);
  TMO;

  r = g_api.SendSYNCMsg(PORT, 0x80, 100, 5, 1);
  ApiLog("SendSYNCMsg(0x80,100,5) -> %d", r);

  memset(cob, 0xAA, sizeof(cob));
  memset(tmo, 0xBB, sizeof(tmo));
  memset(tms, 0xCC, sizeof(tms));
  r = g_api.GetCyclicSYNCInfo(PORT, cob, tmo, tms, 1);
  ApiLog("GetCyclicSYNCInfo -> %d cob=[%04x %04x %04x] tmo=[%d %d] tms=[%u %u]", r, cob[0], cob[1], cob[2], tmo[0], tmo[1], tms[0], tms[1]);

  memset(st, 0xAA, sizeof(st));
  r = g_api.GetCANStatus(PORT, st);
  ApiLog("GetCANStatus -> %d status=[%d %d]", r, st[0], st[1]);
  r = g_api.GetCANStatus(PORT, st);  // перезапуск без pre-check [№7]
  ApiLog("GetCANStatus again -> %d status=[%d %d]", r, st[0], st[1]);

  r = g_api.MasterSendBootupMsg(PORT, 1);  // [№5] ответ теряется
  ApiLog("MasterSendBootupMsg -> %d", r);

  r = g_api.InstallBootUpISR(PORT, DummyISR);
  ApiLog("InstallBootUpISR -> %d", r);
  r = g_api.RemoveBootUpISR(PORT);
  ApiLog("RemoveBootUpISR -> %d", r);
  r = g_api.InstallEMCYISR(PORT, DummyISR);
  ApiLog("InstallEMCYISR -> %d", r);
  r = g_api.RemoveEMCYISR(PORT);
  ApiLog("RemoveEMCYISR -> %d", r);
  r = g_api.InstallNMTErrISR(PORT, DummyISR);
  ApiLog("InstallNMTErrISR -> %d", r);
  r = g_api.RemoveNMTErrISR(PORT);
  ApiLog("RemoveNMTErrISR -> %d", r);
  r = g_api.InstallReadSDOISR(PORT, DummyISR);  // slave-ISR при node=0
  ApiLog("InstallReadSDOISR(node=0) -> %d", r);
  r = g_api.InstallWriteSDOISR(PORT, DummyISR);
  ApiLog("InstallWriteSDOISR(node=0) -> %d", r);
  r = g_api.InstallRxPDOISR(PORT, DummyISR);
  ApiLog("InstallRxPDOISR(node=0) -> %d", r);
  r = g_api.InstallRemotePDOISR(PORT, DummyISR);
  ApiLog("InstallRemotePDOISR(node=0) -> %d", r);

  (void)i;
  Shutdown();
}

//---------------------------------------------------------------------------//
// S11. events: очередь событий класса 0x40 + геттеры + EMCY-заглушка IsNew
//---------------------------------------------------------------------------//
// Формат события: [40][x][y][маска EvtMask][поля...] — маска в p[3], поля с p[4]
static BYTE EV_BOOTUP[] = {0x40, 0x00, 0x00, EVTM_BOOTUP, 7};
static BYTE EV_EMCY[] = {0x40, 0x00, 0x00, EVTM_EMCY, 1, 2, 3, 4, 5, 6, 7, 8, 3};
static BYTE EV_NMT[] = {0x40, 0x00, 0x00, EVTM_NMTERR, 3, 2};
static BYTE EV_RSDO[] = {0x40, 0x00, 0x00, EVTM_READSDO, 0x00, 0x05, 0x60, 1};
// WSDO: [len=5][d0 (геттером пропускается)][ih][il][sub][WData] — всего 5 байт данных
static BYTE EV_WSDO[] = {0x40, 0x00, 0x00, EVTM_WRITESDO, 5, 0x00, 0x05, 0x60, 2, 0xAA};
static BYTE EV_RPDO[] = {0x40, 0x00, 0x00, EVTM_REMOTEPDO, 0x85, 0x03};
static BYTE EV_XPDO[] = {0x40, 0x00, 0x00, EVTM_RXPDO, 0x05, 0x02, 3, 0xDE, 0xAD, 0xBE};

static void PushEvent(BYTE *p, int n) {
  // очередь событий устройства: сработает перед ответом на триггерный класс
  g_cfg.triggerCls = 0x09;
  TestQueueEvent(p, n);
}

static void sc_events() {
  WORD r, idx, cob;
  BYTE port, node, mode, sub, wlen, data[16];
  int i;

  InitPort(0);
  TMO;

  PushEvent(EV_BOOTUP, sizeof(EV_BOOTUP));
  PushEvent(EV_EMCY, sizeof(EV_EMCY));
  PushEvent(EV_NMT, sizeof(EV_NMT));
  PushEvent(EV_RSDO, sizeof(EV_RSDO));
  PushEvent(EV_WSDO, sizeof(EV_WSDO));
  PushEvent(EV_RPDO, sizeof(EV_RPDO));
  PushEvent(EV_XPDO, sizeof(EV_XPDO));

  memset(data, 0xCC, sizeof(data));
  r = g_api.GetNodeList(PORT, data, 1);  // триггер: события перед ответом
  ApiLog("GetNodeList(trigger) -> %d list=[%s]", r, HexStr(data, 16));
  Sleep(300);  // RX-поток разобрал события

  node = 0xAA;
  r = g_api.GetBootUpNodeAfterAdd(&port, &node);
  ApiLog("GetBootUpNodeAfterAdd -> %d port=%d node=%d", r, port, node);
  r = g_api.GetBootUpNodeAfterAdd(&port, &node);
  ApiLog("GetBootUpNodeAfterAdd(empty) -> %d", r);

  memset(data, 0xCC, sizeof(data));
  r = g_api.GetEMCYData(&port, &node, data);
  ApiLog("GetEMCYData -> %d port=%d node=%d data=[%s]", r, port, node, HexStr(data, 8));
  r = g_api.GetEMCYData(&port, &node, data);
  ApiLog("GetEMCYData(empty) -> %d", r);

  mode = 0xAA;
  r = g_api.GetNMTError(&port, &node, &mode);
  ApiLog("GetNMTError -> %d port=%d node=%d mode=%d", r, port, node, mode);
  r = g_api.GetNMTError(&port, &node, &mode);
  ApiLog("GetNMTError(empty) -> %d", r);

  sub = 0xAA;
  r = g_api.GetMasterReadSDOEvent(&port, &idx, &sub);
  ApiLog("GetMasterReadSDOEvent -> %d port=%d idx=0x%04x sub=%d", r, port, idx, sub);
  r = g_api.GetMasterReadSDOEvent(&port, &idx, &sub);
  ApiLog("GetMasterReadSDOEvent(empty) -> %d", r);

  wlen = 0xAA;
  r = g_api.GetMasterWriteSDOEvent(&port, &idx, &sub, &wlen, data);
  ApiLog("GetMasterWriteSDOEvent -> %d port=%d idx=0x%04x sub=%d len=%d d=[%s]", r, port, idx, sub, wlen,
         HexStr(data, wlen != 0xAA && wlen ? wlen : 0));
  r = g_api.GetMasterWriteSDOEvent(&port, &idx, &sub, &wlen, data);
  ApiLog("GetMasterWriteSDOEvent(empty) -> %d", r);

  cob = 0xAAAA;
  r = g_api.GetMasterRemotePDOEvent(&port, &cob);
  ApiLog("GetMasterRemotePDOEvent -> %d port=%d cob=0x%04x", r, port, cob);
  r = g_api.GetMasterRemotePDOEvent(&port, &cob);
  ApiLog("GetMasterRemotePDOEvent(empty) -> %d", r);

  wlen = 0xAA;
  r = g_api.GetMasterRxPDOEvent(&port, &cob, &wlen, data);
  ApiLog("GetMasterRxPDOEvent -> %d port=%d cob=0x%04x len=%d d=[%s]", r, port, cob, wlen, HexStr(data, wlen != 0xAA && wlen ? wlen : 0));
  r = g_api.GetMasterRxPDOEvent(&port, &cob, &wlen, data);
  ApiLog("GetMasterRxPDOEvent(empty) -> %d", r);

  memset(data, 0xCC, sizeof(data));
  wlen = 0xAA;
  r = g_api.ReadLastEMCY(PORT, 5, &wlen, data, 1);
  ApiLog("ReadLastEMCY -> %d isNew=%d data=[%s]", r, wlen, HexStr(data, 8));

  g_api.InstallEMCYISR(PORT, DummyISR);  // ISR форсирует isNew=0
  r = g_api.ReadLastEMCY(PORT, 5, &wlen, data, 1);
  ApiLog("ReadLastEMCY(isr on) -> %d isNew=%d", r, wlen);
  g_api.RemoveEMCYISR(PORT);
  r = g_api.ReadLastEMCY(PORT, 5, &wlen, data, 1);
  ApiLog("ReadLastEMCY(isr off) -> %d isNew=%d", r, wlen);

  (void)i;
  Shutdown();
}

//---------------------------------------------------------------------------//
// S12. slave_resp: мастер-слейв (node=5), ISR, ResponseMasterSDO/PDO
//---------------------------------------------------------------------------//
static void sc_slave_resp() {
  WORD r, idx, cob;
  BYTE resp[4] = {1, 2, 3, 4};
  BYTE pdata[4] = {0xA1, 0xA2, 0xA3, 0xA4};

  InitPort(5);  // slave-режим
  TMO;

  r = g_api.InstallReadSDOISR(PORT, DummyISR);
  ApiLog("InstallReadSDOISR(node=5) -> %d", r);
  r = g_api.InstallWriteSDOISR(PORT, DummyISR);
  ApiLog("InstallWriteSDOISR(node=5) -> %d", r);
  r = g_api.InstallRxPDOISR(PORT, DummyISR);
  ApiLog("InstallRxPDOISR(node=5) -> %d", r);
  r = g_api.InstallRemotePDOISR(PORT, DummyISR);
  ApiLog("InstallRemotePDOISR(node=5) -> %d", r);
  r = g_api.RemoveReadSDOISR(PORT);
  ApiLog("RemoveReadSDOISR -> %d", r);
  r = g_api.RemoveWriteSDOISR(PORT);
  ApiLog("RemoveWriteSDOISR -> %d", r);
  r = g_api.RemoveRxPDOISR(PORT);
  ApiLog("RemoveRxPDOISR -> %d", r);
  r = g_api.RemoveRemotePDOISR(PORT);
  ApiLog("RemoveRemotePDOISR -> %d", r);

  r = g_api.ResponseMasterSDO(PORT, 0, 0x2000, 1, 4, resp);  // read-ответ
  ApiLog("ResponseMasterSDO(read,4B) -> %d", r);
  r = g_api.ResponseMasterSDO(PORT, 1, 0x2000, 1, 4, resp);  // write-ответ
  ApiLog("ResponseMasterSDO(write,4B) -> %d", r);
  r = g_api.ResponseMasterSDO(PORT, 0, 0x2000, 1, 0, resp);  // Len=0 -> CPM_DataLenErr
  ApiLog("ResponseMasterSDO(read,len=0) -> %d", r);
  r = g_api.ResponseMasterPDO(PORT, 0x185, 4, pdata);
  ApiLog("ResponseMasterPDO(0x185,4B) -> %d", r);

  (void)idx;
  (void)cob;
  Shutdown();
}

//---------------------------------------------------------------------------//
// S13. eds: конфигурация по РЕАЛЬНЫМ EDS-файлам (eds/, копируются драйвером
// в рабочий каталог) + «липкий» путь/статус [№10]. Порядок важен: путь без
// NUL накапливает мусор, поэтому сначала короткое имя (MK523.eds), затем
// длинное (GCAN), затем короткое bad.eds (портится буфер), затем повтор.
//---------------------------------------------------------------------------//
static void WriteFile2(const char *name, const char *content) {
  FILE *f = fopen(name, "w");
  if (!f)
    return;
  fputs(content, f);
  fclose(f);
}

static void sc_eds() {
  WORD r;

  InitPort(0);
  TMO;

  WriteFile2("bad.eds",
             "[1005]\n"
             "DefaultValue=0x80\n"
             "[Dummy]\n"
             "DefaultValue=0\n");

  r = g_api.EDS_Load(PORT, 5, (char *)"MK523.eds", 50, 300, 1);
  ApiLog("EDS_Load(MK523) -> %d", r);

  r = g_api.EDS_Load(PORT, 5, (char *)"GCAN-4056-230811.eds", 50, 300, 1);
  ApiLog("EDS_Load(GCAN) -> %d", r);

  r = g_api.EDS_Load(PORT, 5, (char *)"bad.eds", 50, 300, 1);  // путь портится остатком [№10]
  ApiLog("EDS_Load(bad) -> %d", r);

  r = g_api.EDS_Load(PORT, 5, (char *)"GCAN-4056-230811.eds", 50, 300, 1);
  ApiLog("EDS_Load(GCAN again) -> %d", r);  // липкий статус

  Shutdown();
}

//---------------------------------------------------------------------------//
// S14. err_paths: вызовы до/после инициализации, неверный порт
//---------------------------------------------------------------------------//
static void sc_err_paths() {
  WORD r, ver;
  BYTE st, buf[64];
  DWORD rdlen;

  r = g_api.GetVersion();
  ApiLog("GetVersion() -> %d", r);

  ver = 0xAAAA;
  r = g_api.GetFirmwareVersion(PORT, &ver, 1);
  ApiLog("GetFirmwareVersion(not init) -> %d ver=0x%04x", r, ver);

  st = 0xAA;
  r = g_api.GetCANStatus(PORT, &st);
  ApiLog("GetCANStatus(not init) -> %d st=%d", r, st);

  rdlen = 0xAAAA;
  r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
  ApiLog("SDOReadData(not init) -> %d RDLen=%u", r, rdlen);

  r = g_api.PDOWrite_Fast(PORT, 0x185, 2, 4, buf);
  ApiLog("PDOWrite_Fast(not init) -> %d", r);

  r = g_api.InitMaster(0, 0, 3, 1);  // порт 0
  ApiLog("InitMaster(port=0) -> %d", r);

  InitPort(0);
  Shutdown();

  r = g_api.ShutdownMaster(PORT);
  ApiLog("ShutdownMaster(twice) -> %d", r);

  ver = 0xAAAA;
  r = g_api.GetFirmwareVersion(PORT, &ver, 1);
  ApiLog("GetFirmwareVersion(after shutdown) -> %d ver=0x%04x", r, ver);
}

//===========================================================================//
// С15..С24. СЦЕНАРИИ ИЗ ФИРМЕННОЙ УТИЛИТЫ CPMUtility.exe (V2.63)           //
//                                                                           //
// Источник — декомпиляция CPMUtility.exe (WinForms/C#, обёртка APIClass):   //
// docs/utility_scenarios.md. Вызовы повторяют утилиту буквально: аргументы, //
// размеры буферов, BlockMode, коды-ожидание 40/41, опрос по таймеру 100 мс.  //
//===========================================================================//

// [APIClass] константы обёртки: DelayTime[BoardNo] по индексу скорости
// (10k..1000k), ResTimeout, тик таймеров форм
static const WORD DELAY_BY_BAUD[8] = {15, 7, 3, 1, 1, 0, 0, 0};
#define UT_DELAY DELAY_BY_BAUD[3]  // мастер подключается с baud=3 (125k)
#define UT_RTO 200                 // APIClass.ResTimeout
#define UT_POLL 100                // Timer_Scan / Timer_Test / Timer_CheckEvent

// Опрос неблокирующего запроса по образцу таймера утилиты (тик 100 мс):
// повторять вызов, пока код 40 (Wait) / 41 (Processing). Число итераций
// зависит от таймингов — в лог идёт только итоговый код.
static WORD PollNb(WORD (*call)(void)) {
  WORD r = call();
  int i;
  for (i = 0; i < 50 && (r == 40 || r == 41); i++) {
    Sleep(UT_POLL);
    r = call();
  }
  return r;
}

// Разбор битовой карты узлов, как в NodeScan_Scan: бит j байта i = узел 8*i+j.
// found — карта из ScanNode, added — из GetNodeList; узел есть в обеих картах
// -> уже добавлен (список «Add Node»), иначе кандидат (список «Total Node»).
static void LogNodeLists(const BYTE *found, const BYTE *added) {
  char scan[1400], add[1400];
  int i, j, node;
  scan[0] = add[0] = 0;
  for (i = 0; i < 16; i++)
    for (j = 0; j < 8; j++) {
      node = i * 8 + j;
      if (!(found[i] & (1 << j)))
        continue;
      sprintf(scan + strlen(scan), " Node:%03d", node);
      if (added[i] & (1 << j))
        sprintf(add + strlen(add), " Node:%03d", node);
    }
  ApiLog("Scan_List=[%s ] AddNode_List=[%s ]", scan, add);
}

// Параметры PDO — содержимое «PDO Parameter Status» / «PDO Mapping Status»
static void LogPdoMap(const char *what, WORD cobid) {
  BYTE rxtx = 0xAA, txtype = 0xAA, entrycnt = 0xAA;
  WORD r, pdono = 0xAA, evt = 0xAA;
  DWORD map[8];

  memset(map, 0xBB, sizeof(map));
  r = g_api.GetPDOMapInfo(PORT, cobid, &pdono, &rxtx, &txtype, &evt, &entrycnt, map, 1);
  ApiLog("%s: GetPDOMapInfo(0x%03X) -> %d no=%d RxTx=%d TxType=%d EventTimer=%d EntryCnt=%d map=[%s]", what, cobid, r, pdono, rxtx, txtype, evt,
         entrycnt, r == 0 && entrycnt <= 8 ? HexStr((BYTE *)map, entrycnt * 4) : "");
}

// [NodeScan.SetNodeObjectTree] чтение объекта узла после AddNode/EDS_Load:
// имя устройства (0x1008), число записей в 4 картах, SYNC/EMCY COB-ID,
// списки Rx/Tx PDO с параметрами каждого. Буферы — как в утилите.
static void ReadNodeObjectTree(BYTE node, BYTE isEds) {
  static const WORD mapIdx[4] = {0x6200, 0x6411, 0x6000, 0x6401};  // Rx×2, Tx×2
  BYTE data[50], cnt;
  WORD ids[50], r, cob;
  DWORD len;
  int i, k;

  if (!isEds) {  // без EDS имя и карты читаются по SDO
    memset(data, 0xCC, sizeof(data));
    len = 0;
    r = g_api.SDOReadData(PORT, node, 0x1008, 0, &len, data, 1);
    ApiLog("SDOReadData(%d,0x1008,0) name -> %d RDLen=%u data=[%s]", node, r, len, r == 0 && len <= sizeof(data) ? HexStr(data, (int)len) : "");
    for (k = 0; k < 4; k++) {
      memset(data, 0xCC, sizeof(data));
      len = 0;
      r = g_api.SDOReadData(PORT, node, mapIdx[k], 0, &len, data, 1);
      ApiLog("SDOReadData(%d,0x%04X,0) map -> %d RDLen=%u cnt=%d", node, mapIdx[k], r, len, r == 0 && len ? data[0] : -1);
    }
  }

  cob = 0xAAAA;  // ошибка -> «SYNC: Null»
  r = g_api.GetSYNCID(PORT, node, &cob, 1);
  ApiLog("GetSYNCID(%d) -> %d cob=0x%04X \"%s\"", node, r, cob, r ? "SYNC: Null" : "");
  cob = 0xAAAA;  // ошибка -> «EMCY: Null»
  r = g_api.GetEMCYID(PORT, node, &cob, 1);
  ApiLog("GetEMCYID(%d) -> %d cob=0x%04X \"%s\"", node, r, cob, r ? "EMCY: Null" : "");

  cnt = 0;
  memset(ids, 0xCC, sizeof(ids));
  r = g_api.GetRxPDOID(PORT, node, &cnt, ids, 1);
  ApiLog("GetRxPDOID(%d) -> %d cnt=%d ids=[%s]", node, r, cnt, r == 0 && cnt <= 50 ? HexStr((BYTE *)ids, cnt * 2) : "");
  for (i = 0; r == 0 && i < cnt; i++)
    LogPdoMap("  RxPDO", ids[i]);

  cnt = 0;
  memset(ids, 0xCC, sizeof(ids));
  r = g_api.GetTxPDOID(PORT, node, &cnt, ids, 1);
  ApiLog("GetTxPDOID(%d) -> %d cnt=%d ids=[%s]", node, r, cnt, r == 0 && cnt <= 50 ? HexStr((BYTE *)ids, cnt * 2) : "");
  for (i = 0; r == 0 && i < cnt; i++)
    LogPdoMap("  TxPDO", ids[i]);
}

//---------------------------------------------------------------------------//
// S15. u_connect: диалог «Initial Master» — GetVersion, таймаут до init,
//     InitMaster для всех 8 скоростей, ISR после успешного init, ошибка и повтор
//---------------------------------------------------------------------------//
static void sc_u_connect() {
  static const DWORD funByBaud[8] = {4500, 4000, 3500, 3000, 2500, 2000, 1500, 1000};  // (7-baud)*500+1000
  WORD r, ver;
  BYTE baud;
  DWORD t0, dt;

  r = g_api.GetVersion();  // < 200 -> "driver is old version"
  ApiLog("GetVersion() -> %d (%s)", r, r < 200 ? "old version" : "ok");

  // [Btn_Add ">"] SetFunctionTimeout вызывается ДО InitMaster, пока порт не
  // открыт. Наблюдаем, какой таймаут действовал: прошивка молчит на классе
  // 0x05, ждём до таймаута (по умолчанию 1000 против 3000 запрошенных).
  g_api.SetFunctionTimeout(PORT, 3000);
  InitPort(0);
  g_cfg.silent[5] = true;
  t0 = GetTickCount();
  ver = 0xAAAA;
  r = g_api.GetFirmwareVersion(PORT, &ver, 1);
  dt = GetTickCount() - t0;
  ApiLog("GetFirmwareVersion silent -> %d ver=0x%04x, ждали ~%u мс (просили 3000 ДО InitMaster)", r, ver, (unsigned)(dt / 1000 * 1000));
  g_cfg.silent[5] = false;
  Shutdown();  // Btn_Del "<"

  for (baud = 0; baud < 8; baud++) {  // 10k,20k,50k,125k,250k,500k,800k,1000k
    g_api.SetFunctionTimeout(PORT, funByBaud[baud]);
    r = g_api.InitMaster(PORT, 0, baud, 1);  // node = 0
    ApiLog("InitMaster(node=0, baud=%d, block=1) -> %d", baud, r);
    if (r == 0) {  // обёртка ставит ISR только при успехе
      r = g_api.InstallNMTErrISR(PORT, DummyISR);
      ApiLog("InstallNMTErrISR -> %d", r);
      r = g_api.InstallEMCYISR(PORT, DummyISR);
      ApiLog("InstallEMCYISR -> %d", r);
    } else {
      ApiLog("  \"Initialize Master Error = %d\"", r);
    }
    ver = 0;  // выделение мастера в дереве
    r = g_api.GetFirmwareVersion(PORT, &ver, 1);
    ApiLog("GetFirmwareVersion -> %d ver=%d%s", r, ver, r ? "  \"Unknow Version\"" : "");
    r = g_api.GetVersion();
    ApiLog("Dll Version: GetVersion() -> %d", r);
    Shutdown();  // Btn_Del "<"
  }

  // Устройство не отвечает на команду инициализации -> ошибка, затем повтор «>»
  g_api.SetFunctionTimeout(PORT, 1000);
  g_cfg.silent[2] = true;
  r = g_api.InitMaster(PORT, 0, 3, 1);
  ApiLog("InitMaster silent -> %d  \"Initialize Master Error = %d\"", r, r);
  g_cfg.silent[2] = false;
  r = g_api.InitMaster(PORT, 0, 3, 1);
  ApiLog("InitMaster retry -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// S16. u_scan: диалог «Add Node» — скан в неблокирующем режиме с опросом
//     ScanNode(0,0,block=0): 41 -> ... -> 0, списки узлов, таймаут скана
//---------------------------------------------------------------------------//
static BYTE s_scanList[16];

static WORD NbScanNode(void) {
  return g_api.ScanNode(PORT, 0, 0, s_scanList, 0);
}

static void sc_u_scan() {
  BYTE added[16];
  WORD r;

  InitPort(0);
  TMO;
  memset(s_scanList, 0xAA, sizeof(s_scanList));
  memset(added, 0xAA, sizeof(added));

  // [Timer_Scan_Tick, первый тик] на время скана таймаут увеличивают на 3000
  g_api.SetFunctionTimeout(PORT, 400 + 3000);
  r = NbScanNode();                          // S_Node = E_Node = 0, block = 0
  ApiLog("ScanNode(0,0,block=0) -> %d", r);  // 41 — «принято, выполняется»
  r = PollNb(NbScanNode);                    // опрос по тикам таймера
  ApiLog("ScanNode poll -> %d list=[%s]", r, HexStr(s_scanList, 16));
  g_api.SetFunctionTimeout(PORT, 400);  // [NodeScan_Scan] восстановить
  if (r != 0)
    ApiLog("\"Node Scan Error = %d\"", r);

  r = g_api.GetNodeList(PORT, added, 1);  // уже добавленные узлы
  ApiLog("GetNodeList -> %d list=[%s]", r, HexStr(added, 16));
  LogNodeLists(s_scanList, added);

  // Устройство молчит: 41 -> 40 ... -> 35 -> «Node Scan Error = 35»
  g_cfg.silent[8] = true;
  g_api.SetFunctionTimeout(PORT, 400 + 3000);
  memset(s_scanList, 0xAA, sizeof(s_scanList));
  r = NbScanNode();
  ApiLog("ScanNode(0,0,block=0) silent -> %d", r);
  Sleep(UT_POLL);
  r = NbScanNode();
  ApiLog("ScanNode poll silent -> %d", r);  // ещё ждём
  r = PollNb(NbScanNode);
  ApiLog("ScanNode poll silent -> %d", r);
  g_api.SetFunctionTimeout(PORT, 400);
  g_cfg.silent[8] = false;
  if (r != 0)
    ApiLog("\"Node Scan Error = %d\"", r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S17. u_addnode: «Add Node» — AddNode(block=0) с опросом, состояние узла и
//     чтение его объекта (SetNodeObjectTree), повторное добавление, '(' при
//     опросе, удаление
//---------------------------------------------------------------------------//
static BYTE s_nbNode, s_nbMode;
static WORD s_nbDelay, s_nbRto;

static WORD NbAddNode(void) {
  return g_api.AddNode(PORT, s_nbNode, s_nbMode, s_nbDelay, s_nbRto, 0);
}

static void sc_u_addnode() {
  BYTE state;
  WORD r;

  InitPort(0);
  TMO;

  // [Btn_Add ">"] AddMode=1, DelayTime[BoardNo], ResTimeout=200, block=0
  g_api.SetFunctionTimeout(PORT, 400 + 3000);  // первый тик
  s_nbNode = 7;
  s_nbMode = 1;
  s_nbDelay = UT_DELAY;
  s_nbRto = UT_RTO;
  r = NbAddNode();
  ApiLog("AddNode(7,mode=1,delay=%d,rto=%d,block=0) -> %d", UT_DELAY, UT_RTO, r);
  r = PollNb(NbAddNode);
  ApiLog("AddNode(7) poll -> %d", r);
  g_api.SetFunctionTimeout(PORT, 400);
  if (r != 0)
    ApiLog("\"Add Node Error = %d\"", r);

  state = 0xAA;  // узел добавлен: состояние и дерево
  r = g_api.NMTGetState(PORT, 7, &state, 1);
  ApiLog("NMTGetState(7) -> %d state=%d%s", r, state, r ? "  (Unknow State)" : "");
  ReadNodeObjectTree(7, 0);

  // Повторное добавление уже добавленного узла (утилита ожидает статус 10 = NodeExist)
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) again,block=1 -> %d", r);

  // Устройство ответило '(' и «зависло»: опрос даёт 40 (DLL отменяет запрос),
  // затем Wait, а по таймауту Fun+3000 -> 35 -> «Add Node Error = 35»
  g_api.SetFunctionTimeout(PORT, 400 + 3000);
  g_cfg.addNodeProcessing = true;  // '(' без досылки данных
  s_nbNode = 8;
  r = NbAddNode();
  ApiLog("AddNode(8,block=0) proc -> %d", r);
  Sleep(UT_POLL);
  r = NbAddNode();
  ApiLog("AddNode(8) poll after'(' -> %d", r);
  r = PollNb(NbAddNode);
  ApiLog("AddNode(8) poll -> %d", r);
  g_api.SetFunctionTimeout(PORT, 400);
  if (r != 0)
    ApiLog("\"Add Node Error = %d\"", r);

  // [Btn_Del "<"]
  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d%s", r, r ? "  \"Remove Node Error = N\"" : "");
  r = g_api.RemoveNode(PORT, 8, 1);
  ApiLog("RemoveNode(8) -> %d", r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S18. u_slave_test: диалог «Test Slave Object» — AddNode(AddMode=2) с
//     опросом, 12 чтений SDO по одному на тик (byte[256]), RemoveNode
//---------------------------------------------------------------------------//
static void sc_u_slave_test() {
  /* TestFlag 1..12: [1000],[1005],[1008],[1014]:0; [1400..1403]:1; [1800..1803]:1 */
  static const WORD tIdx[12] = {0x1000, 0x1005, 0x1008, 0x1014, 0x1400, 0x1401, 0x1402, 0x1403, 0x1800, 0x1801, 0x1802, 0x1803};
  static const BYTE tSub[12] = {0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1};
  BYTE node = 7, data[256];  // byte[256] в Timer_Test_Tick
  WORD r, i;
  DWORD len;

  InitPort(0);
  TMO;

  // [Btn_SlaveTest] AddNode(Node, AddMode=2) в цикле с Sleep(1), пока 40/41.
  // 10 = NodeExist -> узел после теста не удалять; 0 -> удалить; иное -> «Err»
  s_nbNode = node;
  s_nbMode = 2;
  s_nbDelay = UT_DELAY;
  s_nbRto = UT_RTO;
  r = NbAddNode();
  ApiLog("AddNode(%d,mode=2,block=0) -> %d", node, r);
  r = PollNb(NbAddNode);
  ApiLog("AddNode(%d) poll -> %d%s", node, r, r == 0 ? "  RemoveNode=1" : r == 10 ? "  NodeExist, RemoveNode=0" : "  \"Err: Node Add Error = N\"");

  for (i = 0; i < 12; i++) {  // один шаг на тик таймера
    memset(data, 0xCC, sizeof(data));
    len = 0;
    r = g_api.SDOReadData(PORT, node, tIdx[i], tSub[i], &len, data, 1);
    ApiLog("Test 0x%04X-0x%02X -> %d RDLen=%u data=[%s]%s", tIdx[i], tSub[i], r, len,
           (r == 0 || r == 25) && len <= sizeof(data) ? HexStr(data, (int)len) : "",
           (r != 0 && r != 25) ? "  \"Err\""
           : r == 25           ? "  Abort"
                               : "");
  }

  r = g_api.RemoveNode(PORT, node, 1);  // TestFlag > 12: RemoveNode
  ApiLog("RemoveNode(%d) -> %d", node, r);

  Shutdown();
}

//---------------------------------------------------------------------------//
// S19. u_nmt: вкладка NMT — все 5 команд состояния, guarding/heartbeat
//     с нулевыми параметрами (= «Stop Protect»)
//---------------------------------------------------------------------------//
static void sc_u_nmt() {
  /* Combo_State: Pre-operational, Operational, Stop, Reset Node, Reset Communication */
  static const BYTE states[5] = {128, 1, 2, 129, 130};
  static const char *stName[5] = {"Pre-operational", "Operational", "Node Stop", "Reset Node", "Reset Communication"};
  BYTE state;
  WORD r;
  int i;

  InitPort(0);
  TMO;
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);

  for (i = 0; i < 5; i++) {  // [Btn_ChangeState]
    r = g_api.NMTChangeState(PORT, 7, states[i], 1);
    ApiLog("NMTChangeState(7,%d=%s) -> %d", states[i], stName[i], r);
    if (states[i] == 129 || states[i] == 130) {  // после Reset узел пересоздаётся
      state = 0xAA;
      r = g_api.NMTGetState(PORT, 7, &state, 1);
      ApiLog("NMTGetState(7) -> %d state=%d%s", r, state, r ? "  (Unknow State)" : "");
    }
  }

  // [Btn_Guard] GuardTime / LifeFactor; 0 в любом поле = «Stop Protect»
  r = g_api.NMTGuarding(PORT, 7, 100, 3, 1);
  ApiLog("NMTGuarding(7,100,3) -> %d", r);
  r = g_api.NMTGuarding(PORT, 7, 0, 0, 1);
  ApiLog("NMTGuarding(7,0,0) -> %d", r);
  r = g_api.NMTGuarding(PORT, 7, 100, 0, 1);
  ApiLog("NMTGuarding(7,100,0) -> %d", r);
  r = g_api.NMTGuarding(PORT, 7, 0, 3, 1);
  ApiLog("NMTGuarding(7,0,3) -> %d", r);

  // [Btn_Heartbeat] ProduceTime = 0 -> «Stop Protect»
  r = g_api.NMTHeartbeat(PORT, 7, 200, 500, 1);
  ApiLog("NMTHeartbeat(7,200,500) -> %d", r);
  r = g_api.NMTHeartbeat(PORT, 7, 0, 0, 1);
  ApiLog("NMTHeartbeat(7,0,0) -> %d", r);
  r = g_api.NMTHeartbeat(PORT, 7, 500, 0, 1);
  ApiLog("NMTHeartbeat(7,500,0) -> %d", r);

  r = g_api.NMTChangeState(PORT, 99, 1, 1);  // узел не добавлялся
  ApiLog("NMTChangeState(99,op) -> %d", r);

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// S20. u_sync_emcy: вкладки SYNC и EMCY — смена ID, SendSYNCMsg с
//     GetCyclicSYNCInfo до/после (обёртка), Timer=1000, Times=0 (continuous)
//---------------------------------------------------------------------------//
static void LogCyclicSync(const char *what) {
  WORD cob[5], timer[5];
  DWORD times[5];
  WORD r;
  int i;

  memset(cob, 0xAA, sizeof(cob));
  memset(timer, 0xBB, sizeof(timer));
  memset(times, 0xCC, sizeof(times));
  r = g_api.GetCyclicSYNCInfo(PORT, cob, timer, times, 1);
  ApiLog("%s: GetCyclicSYNCInfo -> %d", what, r);
  for (i = 0; i < 5; i++)
    ApiLog("  [%d] Cob ID = %04X , Timer = %d , Times = %u%s", i, cob[i], timer[i], times[i], cob[i] != 0 && times[i] == 0 ? "  Continuous" : "");
}

static void sc_u_sync_emcy() {
  WORD r, cob;

  InitPort(0);
  TMO;
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);

  // [Btn_ChangeSYNCID] «Change New ID»
  r = g_api.ChangeSYNCID(PORT, 7, 0x80, 1);
  ApiLog("ChangeSYNCID(7,0x80) -> %d", r);
  cob = 0xAAAA;
  r = g_api.GetSYNCID(PORT, 7, &cob, 1);
  ApiLog("GetSYNCID(7) -> %d cob=0x%04X", r, cob);

  // [Btn_SendSYNC] поля по умолчанию: Timer 1000, Times 0 = Continuous
  LogCyclicSync("до SendSYNCMsg");
  r = g_api.SendSYNCMsg(PORT, 0x80, 1000, 0, 1);
  ApiLog("SendSYNCMsg(0x80,timer=1000,times=0) -> %d", r);
  LogCyclicSync("после SendSYNCMsg");

  r = g_api.SendSYNCMsg(PORT, 0x81, 500, 3, 1);
  ApiLog("SendSYNCMsg(0x81,timer=500,times=3) -> %d", r);
  LogCyclicSync("после SendSYNCMsg(0x81)");

  // [Btn_ChangeEMCYID] «Change New ID»
  r = g_api.ChangeEMCYID(PORT, 7, 0x80 + 7, 1);
  ApiLog("ChangeEMCYID(7,0x87) -> %d", r);
  cob = 0xAAAA;
  r = g_api.GetEMCYID(PORT, 7, &cob, 1);
  ApiLog("GetEMCYID(7) -> %d cob=0x%04X", r, cob);

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// S21. u_pdo_edit: вкладки RxPDO/TxPDO — New PDO + map info, 8 записей
//     DynamicPDO, изменение/удаление записи, TxType/EventTimer, Change ID,
//     Send Data (PDOWrite offset 0), Remote Data и автопросмотр (byte[8])
//---------------------------------------------------------------------------//
static void sc_u_pdo_edit() {
  BYTE data[100];  // «00 00 00 00 00 00 00 00» по умолчанию
  BYTE rdata[8];   // Remote Data / автопросмотр TxPDO
  BYTE isnew, dlen, e;
  WORD r;

  InitPort(0);
  TMO;
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);

  // ---- RxPDO: «New PDO» Cob 0x205, RxPDO No = 2 (RxTx = 0) ----
  r = g_api.InstallPDO(PORT, 7, 0x205, 0, 2, 1);
  ApiLog("InstallPDO(7,0x205,rpdo,no=2) -> %d", r);
  LogPdoMap("new rpdo", 0x205);

  // «Add >»: EntryData = index<<16 | sub<<8 | len; всего до 8 записей
  for (e = 1; e <= 8; e++) {
    r = g_api.DynamicPDO(PORT, 7, 0x205, 0, e, ((DWORD)(0x6000 + e) << 16) | ((DWORD)e << 8) | 8, 1);
    ApiLog("DynamicPDO(7,0x205,rpdo,e%d) -> %d", e, r);
  }
  LogPdoMap("8 entries", 0x205);

  // «Modify >» записи 2; «Del <» записи 3
  r = g_api.DynamicPDO(PORT, 7, 0x205, 0, 2, (0x6001UL << 16) | (2UL << 8) | 16, 1);
  ApiLog("DynamicPDO(7,0x205,rpdo,e2 modify) -> %d", r);
  r = g_api.RemovePDO(PORT, 7, 0x205, 3, 1);  // Entry >= 1 — удалить запись маппинга
  ApiLog("RemovePDO(7,0x205,entry=3) -> %d", r);
  LogPdoMap("after modify/del", 0x205);

  r = g_api.PDOTxType(PORT, 0x205, 255, 1);  // «Set» transmission type
  ApiLog("PDOTxType(0x205,255) -> %d", r);
  r = g_api.ChangePDOID(PORT, 0x205, 0x215, 1);  // «Change ID»
  ApiLog("ChangePDOID(0x205->0x215) -> %d", r);

  // «Send Data»: offset 0, длина = число введённых байт
  memset(data, 0, 8);
  r = g_api.PDOWrite(PORT, 0x215, 0, 8, data, 1);
  ApiLog("PDOWrite(0x215,off=0,8B) -> %d", r);
  r = g_api.RemovePDO(PORT, 7, 0x215, 0, 1);  // «Remove PDO» (Entry = 0)
  ApiLog("RemovePDO(7,0x215,entry=0) -> %d", r);

  // ---- TxPDO: «New PDO» Cob 0x185, TxPDO No = 1 (RxTx = 1) ----
  r = g_api.InstallPDO(PORT, 7, 0x185, 1, 1, 1);
  ApiLog("InstallPDO(7,0x185,tpdo,no=1) -> %d", r);
  LogPdoMap("new tpdo", 0x185);
  r = g_api.DynamicPDO(PORT, 7, 0x185, 1, 1, (0x2000UL << 16) | (1UL << 8) | 8, 1);
  ApiLog("DynamicPDO(7,0x185,tpdo,e1) -> %d", r);
  r = g_api.PDOTxType(PORT, 0x185, 254, 1);
  ApiLog("PDOTxType(0x185,254) -> %d", r);
  r = g_api.PDOEventTimer(PORT, 0x185, 100, 1);  // «Set» event timer
  ApiLog("PDOEventTimer(0x185,100) -> %d", r);

  // «Remote Data»: PDORemote в буфер byte[8]
  dlen = 0xAA;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.PDORemote(PORT, 0x185, &dlen, rdata, 1);
  ApiLog("PDORemote(0x185) -> %d DLen=%u data=[%s]", r, dlen, r == 0 && dlen <= sizeof(rdata) ? HexStr(rdata, dlen) : "");

  // [Timer_CheckEvent_Tick] автопросмотр TxPDO: один COB-ID за тик, буфер byte[8]
  isnew = 0xAA;
  dlen = 0xAA;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.GetPDOLastData(PORT, 0x185, &isnew, &dlen, rdata, 1);
  ApiLog("Auto 185: GetPDOLastData -> %d isNew=%d DLen=%u data=[%s]", r, isnew, dlen,
         r == 0 && isnew != 0 && isnew != 0xFF && dlen <= sizeof(rdata) ? HexStr(rdata, dlen) : "");
  isnew = 0xAA;
  dlen = 0xAA;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.GetPDOLastData(PORT, 0x185, &isnew, &dlen, rdata, 1);
  ApiLog("Auto 185: GetPDOLastData again -> %d isNew=%d DLen=%u", r, isnew, dlen);

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// S22. u_isr_queue: [APIClass.InitMaster + Timer_CheckEvent_Tick] ISR сам
//     достаёт событие (GetNMTError/GetEMCYData внутри колбэка), главный
//     поток разбирает свою очередь; закрытие без снятия ISR
//---------------------------------------------------------------------------//
static BYTE EV_U_NMT1[] = {0x40, 0x00, 0x00, EVTM_NMTERR, 3, 2};  // mode 2 -> Heartbeat Fail
static BYTE EV_U_NMT2[] = {0x40, 0x00, 0x00, EVTM_NMTERR, 4, 1};  // mode 1 -> Node Guarding Fail
static BYTE EV_U_EMCY1[] = {0x40, 0x00, 0x00, EVTM_EMCY, 7, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
static BYTE EV_U_EMCY2[] = {0x40, 0x00, 0x00, EVTM_EMCY, 9, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};

static volatile LONG s_nmtCnt, s_emcyCnt;
static BYTE s_nmtQ[8][3], s_emcyQ[8][10];

// [APIClass.UserNMTErrISR] — вызывается из RX-потока DLL; в лог не пишем
static void NmtErrIsr(void) {
  BYTE port = 0, node = 0, mode = 0;
  LONG i;
  if (g_api.GetNMTError(&port, &node, &mode) == 0) {
    i = InterlockedIncrement(&s_nmtCnt) - 1;
    if (i < 8) {
      s_nmtQ[i][0] = port;
      s_nmtQ[i][1] = node;
      s_nmtQ[i][2] = mode;
    }
  }
}

// [APIClass.UserEMCYISR]
static void EmcyIsr(void) {
  BYTE port = 0, node = 0, data[8];
  LONG i;
  memset(data, 0, sizeof(data));
  if (g_api.GetEMCYData(&port, &node, data) == 0) {
    i = InterlockedIncrement(&s_emcyCnt) - 1;
    if (i < 8) {
      s_emcyQ[i][0] = port;
      s_emcyQ[i][1] = node;
      memcpy(s_emcyQ[i] + 2, data, 8);
    }
  }
}

static void sc_u_isr_queue() {
  BYTE list[16], port = 0xAA, node = 0xAA, mode = 0xAA, data[8];
  WORD r;
  LONG i, n;

  InitPort(0);
  TMO;

  // [APIClass.InitMaster] оба ISR ставятся сразу после успешного InitMaster
  r = g_api.InstallNMTErrISR(PORT, NmtErrIsr);
  ApiLog("InstallNMTErrISR -> %d", r);
  r = g_api.InstallEMCYISR(PORT, EmcyIsr);
  ApiLog("InstallEMCYISR -> %d", r);

  // События устройства (триггер — ответ на GetNodeList); ISR разбирают их
  // в RX-потоке, складывая в «свою» очередь — как UserNMTErrISR/UserEMCYISR
  PushEvent(EV_U_NMT1, sizeof(EV_U_NMT1));
  PushEvent(EV_U_EMCY1, sizeof(EV_U_EMCY1));
  PushEvent(EV_U_NMT2, sizeof(EV_U_NMT2));
  PushEvent(EV_U_EMCY2, sizeof(EV_U_EMCY2));
  memset(list, 0xAA, sizeof(list));
  r = g_api.GetNodeList(PORT, list, 1);
  ApiLog("GetNodeList(trigger) -> %d", r);
  // RX-поток вызывает ISR раз в 5 витков цикла, а виток при пустом порте
  // длится до ~40 мс: вторая пара событий доходит до ISR лишь через ~0,4 с.
  // Ждём, пока оба ISR разберут по 2 события. Геттеры из главного потока до
  // этого не зовём — иначе события достанутся ему, а не ISR.
  for (i = 0; i < 3000 && (s_nmtCnt < 2 || s_emcyCnt < 2); i++)
    Sleep(1);

  // [Timer_CheckEvent_Tick] PollingNMTEvent / PollingEMCYEvent
  n = s_nmtCnt;
  ApiLog("PollingNMTEvent: %d событие(я)", (int)n);
  for (i = 0; i < n && i < 8; i++)
    ApiLog("  node=%d mode=%d -> %s", s_nmtQ[i][1], s_nmtQ[i][2], s_nmtQ[i][2] == 1 ? "Node Guarding Fail" : "Heartbeat Fail");
  n = s_emcyCnt;
  ApiLog("PollingEMCYEvent: %d событие(я)", (int)n);
  for (i = 0; i < n && i < 8; i++)
    ApiLog("  node=%d EMCY: %s", s_emcyQ[i][1], HexStr(s_emcyQ[i] + 2, 8));

  // Очереди DLL опустошены ISR: повторный опрос — 15 (CPM_DataEmpty)
  r = g_api.GetNMTError(&port, &node, &mode);
  ApiLog("GetNMTError(empty) -> %d", r);
  r = g_api.GetEMCYData(&port, &node, data);
  ApiLog("GetEMCYData(empty) -> %d", r);

  Shutdown();  // [CPMUtility_Closed] без Remove*ISR
}

//---------------------------------------------------------------------------//
// S23. u_eds: диалог «Load EDS File» — EDS_Load(block=0): поток запущен
//     (-> 0), опрос статуса, чтение дерева узла (режим EDS); нет файла
//---------------------------------------------------------------------------//
static char s_edsPath[MAX_PATH];
static BYTE s_edsNode;

static WORD NbEdsLoad(void) {
  return g_api.EDS_Load(PORT, s_edsNode, s_edsPath, UT_DELAY, UT_RTO, 0);
}

static void LoadEdsPolled(BYTE node, const char *path) {
  WORD r;

  s_edsNode = node;
  strcpy(s_edsPath, path);
  g_api.SetFunctionTimeout(PORT, 400 + 3000);  // первый тик таймера диалога
  r = NbEdsLoad();
  ApiLog("EDS_Load(%d,\"%s\",delay=%d,rto=%d,block=0) -> %d", node, path, UT_DELAY, UT_RTO, r);
  // Утилита при коде 0 идёт дальше сразу; для детерминированного лога даём
  // фоновому потоку DLL закончить: опрос, пока 40 (уже выполняется)
  r = PollNb(NbEdsLoad);
  ApiLog("EDS_Load(%d) poll -> %d", node, r);
  g_api.SetFunctionTimeout(PORT, 400);
  if (r != 0)
    ApiLog("\"EDS File Load Error = %d\"", r);
}

static void sc_u_eds() {
  InitPort(0);
  TMO;

  LoadEdsPolled(7, "MK523.eds");
  ReadNodeObjectTree(7, 1);  // режим EDS: без SDO-чтений имени/карт
  LoadEdsPolled(8, "missing.eds");
  LoadEdsPolled(9, "GCAN-4056-230811.eds");

  Shutdown();
}

//---------------------------------------------------------------------------//
// S24. u_sdo_tab: вкладка SDO — чтение/запись по умолчанию (1000:00,
//     «00 00 00 00»), abort как «Abort:» (код 25), буферы byte[100]
//---------------------------------------------------------------------------//
// [Btn_ReadSDO / Btn_SDOWrite] код 25 (Abort) — не ошибка: печатаются данные
static const char *SdoVerdict(WORD r) {
  return r == 25 ? " Abort:" : r ? " Error" : " OK:";
}

static void sc_u_sdo_tab() {
  BYTE rdata[100], wdata[100];  // вкладка SDO: буферы byte[100]
  WORD r, rlen16;
  DWORD rdlen;

  InitPort(0);
  TMO;
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);

  // [Btn_ReadSDO] поля по умолчанию: Index 1000, Sub-index 00
  rdlen = 0;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOReadData(PORT, 7, 0x1000, 0, &rdlen, rdata, 1);
  ApiLog("Read 1000-00 -> %d%s [%s]", r, SdoVerdict(r), (r == 0 || r == 25) && rdlen <= sizeof(rdata) ? HexStr(rdata, (int)rdlen) : "");

  // Устройство ответило abort
  rdlen = 0;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOReadData(PORT, 7, 0x2000, 1, &rdlen, rdata, 1);
  ApiLog("Read 2000-01 -> %d%s [%s]", r, SdoVerdict(r), (r == 0 || r == 25) && rdlen <= sizeof(rdata) ? HexStr(rdata, (int)rdlen) : "");

  // [Btn_SDOWrite] «Write data (Hex)» по умолчанию «00 00 00 00» -> 4 байта
  memset(wdata, 0, sizeof(wdata));
  rlen16 = 0;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOWriteData(PORT, 7, 0x1000, 0, 4, wdata, &rlen16, rdata, 1);
  ApiLog("Write 1000-00: 00 00 00 00 -> %d%s RDLen=%u [%s]", r, SdoVerdict(r), rlen16,
         (r == 0 || r == 25) && rlen16 <= sizeof(rdata) ? HexStr(rdata, rlen16) : "");

  // «0x64» -> последний символ пары, 1 байт; запись в 0x1017:0
  wdata[0] = 0x64;
  rlen16 = 0;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOWriteData(PORT, 7, 0x1017, 0, 1, wdata, &rlen16, rdata, 1);
  ApiLog("Write 1017-00: 64 -> %d%s RDLen=%u [%s]", r, SdoVerdict(r), rlen16,
         (r == 0 || r == 25) && rlen16 <= sizeof(rdata) ? HexStr(rdata, rlen16) : "");

  // 8 байт «00 00 00 00 00 00 00 00» в 0x1010:1 (сохранение)
  rlen16 = 0;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOWriteData(PORT, 7, 0x1010, 1, 8, wdata, &rlen16, rdata, 1);
  ApiLog("Write 1010-01: 8B -> %d%s RDLen=%u [%s]", r, SdoVerdict(r), rlen16,
         (r == 0 || r == 25) && rlen16 <= sizeof(rdata) ? HexStr(rdata, rlen16) : "");

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//===========================================================================//
// С25..С27. СТРАНИЦЫ УСТРОЙСТВ УТИЛИТЫ (CAN-20xxC, PM-xxxx-CPS)             //
//                                                                           //
// Общее для всех страниц (APIClass): вызовы блокирующие (BlockMode=1),      //
// TData — byte[4], RData — byte[100], данные PDO — byte[8]; результат       //
// проверяется только на == 0 (коды 15/25/40/41 не различаются).             //
//===========================================================================//

// [страницы устройств] SDOWriteData: TData byte[4], RData byte[100]
static WORD DevWrite(BYTE node, WORD index, BYTE sub, DWORD len, BYTE b0, BYTE b1, BYTE b2, BYTE b3) {
  BYTE tdata[4] = {b0, b1, b2, b3};
  BYTE rdata[100];
  WORD rlen = 0, r;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOWriteData(PORT, node, index, sub, len, tdata, &rlen, rdata, 1);
  ApiLog("SDOWriteData(%d,0x%04X:%d,%uB,[%s]) -> %d%s", node, index, sub, (unsigned)len, HexStr(tdata, len < 4 ? (int)len : 4), r,
         r ? "  \"Error\"" : "");
  return r;
}

// [страницы устройств] SDOReadData: RData byte[100]
static WORD DevRead(BYTE node, WORD index, BYTE sub) {
  BYTE rdata[100];
  DWORD len = 0;
  WORD r;
  memset(rdata, 0xCC, sizeof(rdata));
  r = g_api.SDOReadData(PORT, node, index, sub, &len, rdata, 1);
  ApiLog("SDOReadData(%d,0x%04X:%d) -> %d RDLen=%u data=[%s]", node, index, sub, r, len,
         r == 0 && len <= sizeof(rdata) ? HexStr(rdata, (int)len) : "");
  return r;
}

// [Timer1_Tick / timer2_Tick] GetPDOLastData в byte[8]; данные обновляются
// только при IsNew != 0 (IsNew = 0xFF — «нет данных», код не проверяется)
static void DevPdoTick(const char *what, WORD cob) {
  BYTE data[8], isnew = 0, dlen = 0;
  WORD r;
  memset(data, 0xCC, sizeof(data));
  r = g_api.GetPDOLastData(PORT, cob, &isnew, &dlen, data, 1);
  ApiLog("%s: GetPDOLastData(0x%03X) -> %d IsNew=%d%s [%s]", what, cob, r, isnew, r == 0 && isnew != 0 && isnew != 0xFF ? "  обновление" : "",
         r == 0 && isnew != 0 && isnew != 0xFF && dlen <= sizeof(data) ? HexStr(data, dlen) : "");
}

//---------------------------------------------------------------------------//
// S25. u_device_io: страницы CAN-20xxC — DI/DO (SDO 0x6000/0x6200), AI «Start
//     detect» (тип 0x2004:ch + event timer 0x180x:5) с опросом PDO по таймеру,
//     AO (0x6411), PWM/счётчики CAN-2088C
//---------------------------------------------------------------------------//
static void sc_u_device_io() {
  static const WORD tpdoIdx[4] = {0x1801, 0x1802, 0x1803, 0x1804};
  WORD r;
  BYTE ch;

  InitPort(0);
  TMO;
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);
  g_cfg.SetPdoData(0x187, 0x287, 0x387, 0x487, 0x570);  // COB-ID страниц DI/AI/счётчиков

  // ---- CAN-2053C (16 DI): «Get DI Status» ----
  DevRead(7, 0x6000, 1);  // DI_data1 = data[0]
  DevRead(7, 0x6000, 2);  // DI_data2 = data[0]

  // ---- CAN-2057C (16 DO): чтение по созданию страницы, «on/off» биты 0..15 ----
  DevRead(7, 0x6200, 1);
  DevRead(7, 0x6200, 2);
  for (ch = 0; ch < 8; ch++)
    DevWrite(7, 0x6200, 1, 1, (BYTE)(1 << ch), 0, 0, 0);
  for (ch = 0; ch < 8; ch++)
    DevWrite(7, 0x6200, 2, 1, (BYTE)(1 << ch), 0, 0, 0);

  // ---- CAN-2054C/2055C/2060C (DI + DO): «Start DI» -> опрос 0x180+N -> «Stop DI» ----
  DevWrite(7, 0x1800, 5, 2, 0xE8, 0x03, 0, 0);  // event timer 1000 мс
  for (ch = 0; ch < 3; ch++)
    DevPdoTick("DI tick", 0x180 + 7);     // timer2, 100 мс
  DevWrite(7, 0x1800, 5, 2, 0, 0, 0, 0);  // stop
  DevPdoTick("DI tick after stop", 0x180 + 7);

  // ---- CAN-2017C/2018C/2019C/2026C (AI): «Start detect AI» -> опрос -> «Stop» ----
  DevWrite(7, 0x2004, 1, 1, 0x08, 0, 0, 0);     // AI Type 0x08 + idx
  DevWrite(7, 0x1801, 5, 2, 0xE8, 0x03, 0, 0);  // каналы 0..3
  DevWrite(7, 0x2004, 5, 1, 0x0E, 0, 0, 0);     // J Type (2018C/2019C)
  DevWrite(7, 0x1802, 5, 2, 0xE8, 0x03, 0, 0);  // каналы 4..7
  DevWrite(7, 0x1803, 5, 2, 0xE8, 0x03, 0, 0);  // 2019C: каналы 8..9
  DevPdoTick("AI tick ch0-3", 0x280 + 7);       // Timer1: 500 мс / 100 мс (2018C)
  DevPdoTick("AI tick ch4-7", 0x380 + 7);
  DevPdoTick("AI tick ch8-9", 0x480 + 7);
  DevWrite(7, 0x1801, 5, 2, 0, 0, 0, 0);  // «Stop detect AI»
  DevWrite(7, 0x1802, 5, 2, 0, 0, 0, 0);

  // ---- CAN-2015C (RTD): запись при создании страницы, «RTD Input Interrupt» ----
  DevWrite(7, 0x2004, 0, 1, 0x20, 0, 0, 0);     // channel_index = -1 -> sub 0
  DevWrite(7, 0x6423, 0, 1, 1, 0, 0, 0);        // включить прерывания
  DevWrite(7, 0x6421, 1, 1, 0, 0, 0, 0);        // режим 0: Upper limit
  DevWrite(7, 0x6424, 1, 4, 0x50, 0xC3, 0, 0);  // предел: LE16 в 4 байтах
  DevWrite(7, 0x6425, 1, 4, 0xB0, 0x3C, 0, 0);
  DevWrite(7, 0x6426, 1, 4, 0x00, 0xC3, 0, 0);
  DevPdoTick("RTD tick", 0x287);  // Timer1, 155 мс

  // ---- CAN-2024C / CAN-2026C (AO): тип канала + RAW (LE16) ----
  DevWrite(7, 0x2004, 1, 1, 0x33, 0, 0, 0);     // -10~10 V
  DevWrite(7, 0x6411, 1, 2, 0x00, 0x40, 0, 0);  // «Start AO»: raw 0x4000
  DevWrite(7, 0x6411, 1, 2, 0, 0, 0, 0);        // «Stop AO»
  DevWrite(7, 0x2004, 7, 1, 0x33, 0, 0, 0);     // 2026C: AO-каналы 7..8
  DevWrite(7, 0x6411, 2, 2, 0xFF, 0x0F, 0, 0);  // RAW 12 бит
  DevWrite(7, 0x6200, 1, 1, 1, 0, 0, 0);        // 2026C «DO_output»: один бит

  // ---- CAN-2088C (PWM + счётчики) ----
  DevWrite(7, 0x3102, 1, 4, 0x40, 0x42, 0x0F, 0);  // частота 1000000 (24 бита)
  DevWrite(7, 0x3103, 1, 2, 0x40, 0xFA, 0, 0);     // {мл.байт частоты, duty 500}
  DevWrite(7, 0x3100, 1, 1, 1, 0, 0, 0);           // «Output PWM»
  DevWrite(7, 0x3100, 1, 1, 0, 0, 0, 0);           // «Stop PWM»
  DevWrite(7, 0x1A04, 0, 1, 2, 0, 0, 0);           // «Start Counter»
  DevWrite(7, 0x1804, 1, 4, 0x70, 0x05, 0, 0);     // COB-ID 0x570
  DevWrite(7, 0x1804, 2, 1, 0xFF, 0, 0, 0);
  for (ch = 0; ch < 4; ch++)
    DevWrite(7, tpdoIdx[ch], 5, 2, 0xF4, 0x01, 0, 0);  // 500 мс
  for (ch = 0; ch < 2; ch++) {                         // Timer1 100 мс, общий byte[8]
    DevPdoTick("Cnt tick 0/1", 0x287);
    DevPdoTick("Cnt tick 2/3", 0x387);
    DevPdoTick("Cnt tick 4/5", 0x487);
    DevPdoTick("Cnt tick 6/7", 0x570);  // константа, без node
  }
  for (ch = 1; ch <= 7; ch++)
    DevWrite(7, 0x3002, ch, 1, 1, 0, 0, 0);  // «Clear Counter»
  for (ch = 0; ch < 4; ch++)
    DevWrite(7, tpdoIdx[ch], 5, 2, 0, 0, 0, 0);  // «Stop Counter»

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// S26. u_pm_meter: страницы PM-3112/3114/3133/3033-CPS и PM-4324A-CPS —
//     чтения при открытии (CheckMCU 0x3211:0, строка версии 0x100A:0, DO),
//     один «тик» опроса измерений (float32 LE, sub до 30), настройки, «save»
//---------------------------------------------------------------------------//
static void sc_u_pm_meter() {
  static const WORD measIdx[10] = {0x3200, 0x3201, 0x3202, 0x3203, 0x3204, 0x3205, 0x3206, 0x3207, 0x3208, 0x3209};
  WORD r, i, m;
  BYTE sub;

  InitPort(0);
  TMO;
  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);

  // ---- PM_Utility_Load (PM-3133/3033) ----
  DevRead(7, 0x3211, 0);  // CheckMCU — признак модели (×2)
  DevRead(7, 0x3211, 0);
  DevRead(7, 0x320B, 5);  // ChartInitial
  DevRead(7, 0x320D, 1);  // WiringMode
  DevRead(7, 0x6200, 1);  // DO1 / DO2
  DevRead(7, 0x2010, 1);  // PowerOn DO
  DevRead(7, 0x100A, 0);  // версия прошивки: строка
  DevRead(7, 0x320D, 2);  // Phase_Seq

  // ---- один тик Timer_GetData (поток пула, период 2000 мс) ----
  for (i = 0; i < 10; i++)  // updateUI: kW..kVAh, Frequency
    for (sub = 1; sub <= 4; sub++)
      DevRead(7, measIdx[i], sub);
  DevRead(7, 0x6200, 1);  // updateUI_DO
  DevRead(7, 0x2010, 1);
  for (sub = 1; sub <= 3; sub++) {  // updateUI_Chart: углы
    DevRead(7, 0x320E, sub);
    DevRead(7, 0x320F, sub);
    DevRead(7, 0x3210, sub);
  }
  DevRead(7, 0x320A, 1);  // VTHD / ITHD
  DevRead(7, 0x320A, 2);
  for (sub = 1; sub <= 30; sub++)
    DevRead(7, 0x3211, sub);  // updateUI_Hsrmonics
  for (sub = 1; sub <= 30; sub++)
    DevRead(7, 0x3212, sub);
  for (i = 0; i < 4; i++)  // updateUI_DipSwell
    for (sub = 1; sub <= 3; sub++)
      DevRead(7, (WORD)(0x3213 + i), sub);

  // ---- «Modify», «DO», «Reset», «save» ----
  DevWrite(7, 0x320B, 1, 2, 100, 0, 0, 0);  // PT = 1.00 -> 100
  DevWrite(7, 0x320B, 2, 2, 1, 0, 0, 0);    // CT = 1
  DevWrite(7, 0x320B, 6, 1, 0, 0, 0, 0);    // DisplayedVolt: Automatic
  DevWrite(7, 0x320B, 3, 1, 1, 0, 0, 0);    // WiringMode: 1P2W-1CT
  DevWrite(7, 0x320B, 5, 1, 0, 0, 0, 0);    // buttonSelectModify
  DevWrite(7, 0x3217, 1, 2, 90, 0, 0, 0);   // Dip limit 90
  DevWrite(7, 0x3217, 2, 2, 110, 0, 0, 0);  // Swell limit 110
  DevWrite(7, 0x3217, 3, 2, 220, 0, 0, 0);  // Base 220
  DevWrite(7, 0x3217, 1, 2, 0, 0, 0, 0);    // «Disable»
  DevWrite(7, 0x3217, 2, 2, 0, 0, 0, 0);
  DevWrite(7, 0x3217, 3, 2, 0, 0, 0, 0);
  DevWrite(7, 0x3217, 4, 2, 0x55, 0, 0, 0);       // Reset Dip counts
  DevWrite(7, 0x3217, 5, 2, 0x55, 0, 0, 0);       // Reset Swell counts
  DevWrite(7, 0x320C, 1, 1, 0x55, 0, 0, 0);       // «Reset Energy» (3133/3033)
  DevWrite(7, 0x6200, 1, 1, 3, 0, 0, 0);          // btn_DO1/DO2: DO1 | DO2<<1
  DevWrite(7, 0x2010, 1, 1, 2, 0, 0, 0);          // btn_PwrOn2
  DevWrite(7, 0x1010, 1, 4, 's', 'a', 'v', 'e');  // сохранение

  // ---- PM-4324A-CPS: Load (Sub_Meter = 0) и тик для Sub_Meter 0 и 7 ----
  DevRead(7, 0x320C, 1);
  DevRead(7, 0x6200, 1);
  DevRead(7, 0x2010, 1);
  DevRead(7, 0x100A, 0);
  DevRead(7, 0x320E, 1);
  DevRead(7, 0x320E, 3);
  for (m = 0; m <= 7; m += 7) {  // updateUI_KwhInfo: sub = Sub*4+i
    for (i = 0; i < 10; i++)
      for (sub = 1; sub <= 4; sub++)
        DevRead(7, measIdx[i], (BYTE)(m * 4 + sub));
    for (sub = 1; sub <= 3; sub++) {  // углы: sub = Sub*3+i
      DevRead(7, 0x320F, (BYTE)(m * 3 + sub));
      DevRead(7, 0x3210, (BYTE)(m * 3 + sub));
      DevRead(7, 0x3211, (BYTE)(m * 3 + sub));
    }
    DevRead(7, 0x320A, (BYTE)(m * 2 + 1));  // VTHD / ITHD: sub = Sub*2+1/2
    DevRead(7, 0x320A, (BYTE)(m * 2 + 2));
  }
  DevWrite(7, 0x320B, 1, 2, 100, 0, 0, 0);   // PT (Sub_Meter < 4)
  DevWrite(7, 0x320B, 2, 2, 1, 0, 0, 0);     // CT
  DevWrite(7, 0x320B, 6, 1, 1, 0, 0, 0);     // Wiring Mode
  DevWrite(7, 0x320B, 7, 1, 0, 0, 0, 0);     // DisplayedVolt
  DevWrite(7, 0x320B, 8, 2, 100, 0, 0, 0);   // PT для Sub_Meter 4..7
  DevWrite(7, 0x320C, 1, 1, 0x55, 0, 0, 0);  // «Reset Energy»
  DevWrite(7, 0x320C, 1, 1, 0, 0, 0, 0);     // buttonSelectModify: Sub+1

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// S27. u_pm_thread: страницы PM опрашивают измерения из System.Threading.Timer
//     (поток пула), а кнопки UI пишут из главного потока — два потока внутри
//     DLL одновременно. Мок «замораживает» ответ одному потоку, пока другой не
//     пришлёт свою команду, поэтому порядок кадров детерминирован.
//---------------------------------------------------------------------------//
static WORD s_thrRc[4];
static DWORD s_thrLen[4];
static BYTE s_thrD[4][4];

// «поток пула» (case 0: updateUI читает float32 0x3200:1..4) либо второй
// поток UI (case 1: «Modify» пишёт PT и CT). В лог не пишет.
static DWORD WINAPI PmWorkerThread(LPVOID param) {
  BYTE rdata[100], tdata[4] = {100, 0, 0, 0};
  WORD rlen = 0;
  int i;
  (void)param;
  if ((int)(INT_PTR)param == 0) {
    for (i = 0; i < 4; i++) {
      s_thrLen[i] = 0;
      s_thrRc[i] = g_api.SDOReadData(PORT, 7, 0x3200, (BYTE)(i + 1), &s_thrLen[i], rdata, 1);
      memcpy(s_thrD[i], rdata, 4);
    }
  } else {
    s_thrRc[0] = g_api.SDOWriteData(PORT, 7, 0x320B, 1, 2, tdata, &rlen, rdata, 1);
    tdata[0] = 1;
    s_thrRc[1] = g_api.SDOWriteData(PORT, 7, 0x320B, 2, 2, tdata, &rlen, rdata, 1);
  }
  return 0;
}

// дождаться, когда мок зафиксирует «замороженный» запрос второго потока
static void WaitHeld(void) {
  int i;
  for (i = 0; i < 2000 && !g_cfg.heldActive; i++)
    Sleep(1);
  ApiLog("второй поток заблокирован в DLL: %s", g_cfg.heldActive ? "да" : "НЕТ (таймаут ожидания)");
}

static void sc_u_pm_thread() {
  HANDLE h;
  WORD r;
  int i;

  InitPort(0);  // таймаут по умолчанию (1000 мс)

  r = g_api.AddNode(PORT, 7, 1, UT_DELAY, UT_RTO, 1);
  ApiLog("AddNode(7) -> %d", r);

  // 1) поток пула читает 0x3200:1 (мок держит ответ) -> UI пишет PT -> ответ отпущен
  g_cfg.Hold(0x10, 0x11);  // 0x10 = SDO read, 0x11 = SDO write
  h = CreateThread(NULL, 0, PmWorkerThread, (LPVOID)0, 0, NULL);
  WaitHeld();
  DevWrite(7, 0x320B, 1, 2, 100, 0, 0, 0);  // buttonModify из главного потока
  WaitForSingleObject(h, 5000);
  CloseHandle(h);
  for (i = 0; i < 4; i++)
    ApiLog("pool: SDOReadData(0x3200:%d) -> %d RDLen=%u data=[%s]", i + 1, s_thrRc[i], s_thrLen[i],
           s_thrRc[i] == 0 && s_thrLen[i] <= 4 ? HexStr(s_thrD[i], (int)s_thrLen[i]) : "");

  // 2) наоборот: второй поток пишет PT (мок держит подтверждение) -> главный читает
  g_cfg.Hold(0x11, 0x10);
  h = CreateThread(NULL, 0, PmWorkerThread, (LPVOID)1, 0, NULL);
  WaitHeld();
  DevRead(7, 0x3200, 1);  // updateUI из главного потока
  WaitForSingleObject(h, 5000);
  CloseHandle(h);
  ApiLog("UI: SDOWriteData(0x320B:1) -> %d, SDOWriteData(0x320B:2) -> %d", s_thrRc[0], s_thrRc[1]);

  r = g_api.RemoveNode(PORT, 7, 1);
  ApiLog("RemoveNode(7) -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// C1. ctx2: smoke-тест изоляции двух контекстов (осмыслен только для
// ctx-API реконструкции; на оригинальной DLL — строка «skipped»)
//---------------------------------------------------------------------------//
HMODULE HarnessModule(void);  // реализация в ctx_adapter.h (harness.cpp)
bool CtxModeActive(void);

static void sc_ctx2() {
  typedef WORD(CALLBACK * F_CreateCtx)(void **);
  typedef WORD(CALLBACK * F_DestroyCtx)(void *);
  typedef WORD(CALLBACK * F_InitMaster)(void *, BYTE, BYTE, BYTE, BYTE);
  // [рефакторинг] номер порта передаёт только InitMaster; остальные — без него
  typedef WORD(CALLBACK * F_GetMasterMode)(void *, BYTE *, BYTE);
  typedef WORD(CALLBACK * F_GetFirmwareVersion)(void *, WORD *, BYTE);

  HMODULE h;
  F_CreateCtx create;
  F_DestroyCtx destroy;
  F_InitMaster initMaster;
  F_GetMasterMode getMode;
  F_GetFirmwareVersion getVer;
  void *b = NULL;
  BYTE mode;
  WORD r, ver;

  if (!CtxModeActive() || (h = HarnessModule()) == NULL) {
    ApiLog("ctx2: skipped (оригинальная DLL — ctx-API нет)");
    return;
  }
#define GFN(name) (F_##name)(void *) GetProcAddress(h, "I7565CPM_" #name)
  create = (F_CreateCtx)(void *)GetProcAddress(h, "I7565CPM_CreateContext");
  destroy = (F_DestroyCtx)(void *)GetProcAddress(h, "I7565CPM_DestroyContext");
  initMaster = GFN(InitMaster);
  getMode = GFN(GetMasterMode);
  getVer = GFN(GetFirmwareVersion);
#undef GFN

  r = create(&b);
  ApiLog("ctx2: CreateContext(B) -> %d distinct=%d", r, b != NULL);

  // Фаза 1: A полностью рабочая сессия на порту 1
  r = g_api.InitMaster(PORT, 0, 3, 1);  // контекст A (адаптера), порт 1
  ApiLog("ctx2: A InitMaster(1, node=0) -> %d", r);
  ver = 0;
  r = g_api.GetFirmwareVersion(PORT, &ver, 1);
  ApiLog("ctx2: A GetFirmwareVersion -> %d ver=0x%04X", r, ver);

  // Фаза 2: B без привязки — guard «порт не привязан».
  // [мок] параллельные сессии недетерминированы (одно устройство на все
  // порты), поэтому B проверяется только на DLL-стороне, без InitMaster.
  // [рефакторинг] «чужого порта» больше нет: номер принимает только
  // InitMaster, непривязанный контекст отвечает 7 на любой вызов.
  mode = 0xAA;
  r = getMode(b, &mode, 1);
  ApiLog("ctx2: B GetMasterMode unbound -> %d (7 = порт не привязан)", r);

  // Фаза 3: уничтожение B не задевает A
  r = destroy(b);
  ApiLog("ctx2: DestroyContext(B) -> %d", r);
  ver = 0;
  r = g_api.GetFirmwareVersion(PORT, &ver, 1);
  ApiLog("ctx2: A GetFirmwareVersion after B destroy -> %d ver=0x%04X", r, ver);

  // Фаза 4: rebind — свежий контекст подхватывает порт 2 (после Shutdown A)
  r = g_api.ShutdownMaster(PORT);
  ApiLog("ctx2: A ShutdownMaster(1) -> %d", r);
  r = create(&b);
  ApiLog("ctx2: CreateContext(B2) -> %d", r);
  r = initMaster(b, 2, 0, 3, 1);  // полный цикл: handshake + мастер
  ApiLog("ctx2: B2 InitMaster(2, node=0) -> %d", r);
  ver = 0;
  r = getVer(b, &ver, 1);
  ApiLog("ctx2: B2 GetFirmwareVersion -> %d ver=0x%04X", r, ver);
  r = destroy(b);
  ApiLog("ctx2: DestroyContext(B2) -> %d", r);
}

//---------------------------------------------------------------------------//
// [verify] Целевые сценарии I7565CPM_SDOWriteData — проверка точности
// реконструкции. Случаи, способные уронить процесс (перелив буфера в одной
// из DLL), вынесены в отдельные сценарии: один сценарий = один процесс.
//---------------------------------------------------------------------------//

static BYTE g_wt[70000];  // TData: хватает на TDLen = 65536+4

static void WtInit(void) {
  DWORD i;
  for (i = 0; i < sizeof(g_wt); i++)
    g_wt[i] = (BYTE)(i * 7 + 3);
}

// Один вызов SDOWriteData(node 5) с логом результата. RData — 128 КБ, всё
// заполнено 0xEE: memcpy длиной (uint16)(rlen-4) у оригинала (до 65535 байт
// при rlen < 4) остаётся в границах буфера, а байты на смещениях 60000/66000
// показывают, докуда дошло копирование.
static WORD WCall(const char *tag, WORD idx, BYTE sub, DWORD len, BYTE block) {
  static BYTE rdata[0x20000];
  WORD rlen16 = 0xAAAA;
  WORD r;
  memset(rdata, 0xEE, sizeof(rdata));
  r = g_api.SDOWriteData(PORT, 5, idx, sub, len, g_wt, &rlen16, rdata, block);
  ApiLog("SDOWriteData(%s) -> %d RDLen=%u RData16=[%s] RData[60000]=%02X RData[66000]=%02X", tag, r, rlen16,
         HexStr(rdata, 16), rdata[60000], rdata[66000]);
  return r;
}

// То же с глубоко занятым стеком (≈330 КБ кадров выше вызова): чтение до
// 64 КБ вверх по стеку остаётся на закоммиченных страницах потока.
static volatile BYTE g_wSink;  // сток: чтение pad после рекурсивного вызова не даёт GCC свернуть её в цикл

static WORD WDeepR(int depth, const char *tag, WORD idx, BYTE sub) {
  volatile BYTE pad[4096];
  WORD r;
  pad[0] = (BYTE)depth;
  if (depth > 0)
    r = WDeepR(depth - 1, tag, idx, sub);
  else
    r = WCall(tag, idx, sub, 4, 1);
  g_wSink = pad[depth & 4095];
  return r;
}

static void w_single(int mode, const char *tag, int deep) {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.sdoWriteMode = mode;
  if (deep)
    (void)WDeepR(80, tag, 0x1010, 3);
  else
    (void)WCall(tag, 0x1010, 3, 4, 1);
  ApiLog("== after %s", tag);  // строки нет, если процесс упал внутри DLL
}

static void w_td(DWORD len) {
  char tag[32];
  InitPort(0);
  TMO;
  WtInit();
  sprintf(tag, "len%lu", (unsigned long)len);
  (void)WCall(tag, 0x1010, 3, len, 1);
  ApiLog("== after %s", tag);
}

// w_ok: вызов без InitMaster; штатные ответы — ack 7 Б (rlen=4), ack+4 Б
// (rlen=8), флаг 0x7F без бита 7; граничные Node/Index/Sub
static void sc_w_ok() {
  static const BYTE nodes[5] = {0, 1, 127, 128, 255};
  static BYTE rdata[0x20000];
  int k;
  WtInit();
  (void)WCall("noinit", 0x1010, 3, 4, 1);  // -> 7
  InitPort(0);
  TMO;
  g_cfg.sdoWriteMode = 0;
  (void)WCall("ack7", 0x1010, 3, 4, 1);
  g_cfg.sdoWriteMode = 1;
  (void)WCall("ack11", 0x2001, 0, 8, 1);
  g_cfg.sdoWriteMode = 5;
  (void)WCall("flag7f", 0xFFFF, 0xFF, 4, 1);
  for (k = 0; k < 5; k++) {
    WORD rlen16 = 0xAAAA;
    WORD r = g_api.SDOWriteData(PORT, nodes[k], 0x1010, 3, 4, g_wt, &rlen16, rdata, 1);
    ApiLog("SDOWriteData(node=%d) -> %d RDLen=%u", nodes[k], r, rlen16);
  }
  g_cfg.sdoWriteMode = 0;
  (void)WCall("nb-ack", 0x3001, 0, 4, 0);  // non-block: 41, ответ ждёт в записи
  Sleep(50);
  (void)WCall("nb-again", 0x3001, 0, 4, 0);  // pre-check: доставка -> разбор -> 0
  Shutdown();
}

// w_abort: флаг с битом 0x80 -> CPM_Abort(25), RDLen=4, RData = 4 байта
static void sc_w_abort() {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.sdoWriteMode = 2;
  (void)WCall("abort80", 0x1000, 0, 1, 1);
  g_cfg.sdoWriteMode = 3;
  (void)WCall("abort81", 0x1001, 0, 2, 1);
  g_cfg.sdoWriteMode = 4;
  (void)WCall("abortff", 0x1002, 0, 4, 1);
  Shutdown();
}

// w_status_err: кадр-статус с кодом != 0 -> код статуса как есть
static void sc_w_status_err() {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.sdoWriteMode = 6;
  (void)WCall("status05", 0x1010, 3, 4, 1);
  g_cfg.sdoWriteMode = 14;
  (void)WCall("wrongnode", 0x1010, 3, 4, 1);  // ответ пришёл на чужой узел -> 35
  Shutdown();
}

// w_long: ответы 97 и 252 байта данных — у оригинала перелив rdata[20]
static void sc_w_long() {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.sdoWriteMode = 12;
  (void)WCall("long97", 0x1010, 3, 4, 1);
  g_cfg.sdoWriteMode = 13;
  (void)WCall("long252", 0x1010, 3, 4, 1);
  g_cfg.sdoWriteMode = 0;
  (void)WCall("after", 0x1010, 3, 4, 1);
  Shutdown();
}

// rlen < 4 при статусе 0: оригинал копирует (uint16)(rlen-4) = 65532..65535 Б
static void sc_w_stzero() { w_single(7, "st0-status0", 0); }
static void sc_w_stzero_deep() { w_single(7, "st0-status0-deep", 1); }
static void sc_w_short3() { w_single(8, "rlen0", 0); }
static void sc_w_short3_deep() { w_single(8, "rlen0-deep", 1); }
static void sc_w_short4_deep() { w_single(9, "rlen1-deep", 1); }
static void sc_w_short5_deep() { w_single(10, "rlen2-deep", 1); }
static void sc_w_short6_deep() { w_single(11, "rlen3-deep", 1); }

// w_flow_paren: '(' на SDO-записи — pre-check и блок-цикл, block/non-block
static DWORD WINAPI wRelease(LPVOID p) {
  int cls = (int)(INT_PTR)p;
  Sleep(150);
  ApiLog("[harness] followup release cls=0x%02X", cls);
  TestFollowupNow(cls);
  return 0;
}

static void wReleaseSoon(int cls) {
  HANDLE t = CreateThread(NULL, 0, wRelease, (LPVOID)(INT_PTR)cls, 0, NULL);
  if (t)
    CloseHandle(t);
}

static void sc_w_flow_paren() {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.parenDefer = true;
  // а) non-block: '(' ждёт в записи
  g_cfg.processing[0x11] = true;
  (void)WCall("a-nb1", 0x1010, 3, 4, 0);  // отправка -> 41
  Sleep(50);
  (void)WCall("a-nb2", 0x1010, 3, 4, 0);  // pre-check: '(' -> отмена -> 40
  (void)WCall("a-nb2b", 0x1010, 3, 4, 0);  // данных ещё нет -> 40
  TestFollowupNow(0x11);
  Sleep(50);
  (void)WCall("a-nb3", 0x1010, 3, 4, 0);  // доставка -> разбор -> 0
  // б) block в pre-check при висящем '(': отмена, цикл до данных из другого потока
  g_cfg.processing[0x11] = true;
  (void)WCall("b-nb1", 0x2001, 0, 8, 0);  // -> 41
  Sleep(50);
  wReleaseSoon(0x11);
  (void)WCall("b-blk-pre", 0x2001, 0, 8, 1);  // '(' -> отмена -> ... данные -> 0
  // в) block: '(' в блок-цикле после отправки
  g_cfg.processing[0x11] = true;
  wReleaseSoon(0x11);
  (void)WCall("c-blk", 0x2002, 1, 4, 1);  // -> 0
  // г) тишина устройства
  g_cfg.silent[0x11] = true;
  (void)WCall("d-nb1", 0x3001, 0, 4, 0);  // -> 41
  (void)WCall("d-nb2", 0x3001, 0, 4, 0);  // pre-check Wait -> 40
  (void)WCall("d-blk", 0x3001, 0, 4, 1);  // pre-check -> таймаут 35
  (void)WCall("d-blk2", 0x3001, 0, 4, 1);  // новая отправка -> 35
  g_cfg.silent[0x11] = false;
  Shutdown();
}

// w_writefail: ошибки ComWrite и отмены; запись остаётся помеченной
static void sc_w_writefail() {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.failWrite[0x11] = 1;
  (void)WCall("wf-blk", 0x1010, 3, 4, 1);  // кадр не записан -> 39
  (void)WCall("wf-nb", 0x1010, 3, 4, 0);  // pre-check: Wait -> 40
  (void)WCall("wf-blk2", 0x1010, 3, 4, 1);  // pre-check: таймаут -> 35
  g_cfg.failWrite[0x11] = 1;
  g_cfg.partialWrite = true;
  (void)WCall("wp-blk", 0x1010, 3, 4, 1);  // короткая запись -> 38
  (void)WCall("wp-blk2", 0x1010, 3, 4, 1);  // pre-check: таймаут -> 35
  g_cfg.partialWrite = false;
  g_cfg.failWrite[0x60] = 1;
  (void)WCall("cf-blk", 0x1010, 3, 4, 1);  // кадр ушёл, отмена не записалась -> 39
  (void)WCall("cf-blk2", 0x1010, 3, 4, 1);  // новая отправка -> 0
  g_cfg.failWrite[0x60] = 1;
  (void)WCall("cf-nb", 0x2001, 0, 8, 0);  // non-block: отмена не записалась -> 39
  (void)WCall("cf-nb2", 0x2001, 0, 8, 0);  // новая отправка -> 41
  (void)WCall("cf-drain", 0x2001, 0, 8, 1);  // забрать ответ предыдущего запроса (pre-check) -> 0
  // '(' в блок-цикле: отмена за командой проходит, отмена из цикла — нет
  g_cfg.parenDefer = true;
  g_cfg.processing[0x11] = true;
  g_cfg.failWrite[0x60] = 2;
  (void)WCall("pf-blk", 0x3001, 0, 4, 1);  // -> 39
  Shutdown();
}

// w_tdlen: TDLen в границах буфера кадра оригинала (tx[512], TDLen <= 503)
static void sc_w_tdlen() {
  InitPort(0);
  TMO;
  WtInit();
  (void)WCall("len0", 0x1010, 3, 0, 1);
  (void)WCall("len1", 0x1010, 3, 1, 1);
  (void)WCall("len4", 0x1010, 3, 4, 1);
  (void)WCall("len100", 0x1010, 3, 100, 1);
  (void)WCall("len248", 0x1010, 3, 248, 1);  // LEN=255 — максимум поля LEN
  (void)WCall("len249", 0x1010, 3, 249, 1);  // LEN заворачивается в 0
  (void)WCall("len256", 0x1010, 3, 256, 1);
  (void)WCall("len300", 0x1010, 3, 300, 1);
  (void)WCall("len503", 0x1010, 3, 503, 1);  // последний влезающий в tx[512]
  Shutdown();
}

// TDLen > 503: у оригинала memcpy выходит за tx[512] в cookie /saved-регистры
static void sc_w_tdlen504() { w_td(504); }
static void sc_w_tdlen600() { w_td(600); }
static void sc_w_tdlen1000() { w_td(1000); }
static void sc_w_tdlen65535() { w_td(65535); }
static void sc_w_tdlen65540() { w_td(65540); }

// Фрагментация входящего кадра (9 Б) с «пустыми» чтениями между порциями
static void w_frag(int idleBefore, int fragBytes, int gapIdle, const char *tag) {
  InitPort(0);
  TMO;
  WtInit();
  Sleep(100);  // слить остатки инициализации
  TestFrag(idleBefore, fragBytes, gapIdle);
  (void)WCall(tag, 0x1010, 3, 4, 1);
  Sleep(100);
  (void)WCall("plain", 0x1010, 3, 4, 1);  // контроль: следующий обмен штатный
  Shutdown();
}

static void sc_w_frag_ctrl() { w_frag(0, 4, 0, "frag0-4-0"); }
static void sc_w_frag7() { w_frag(7, 4, 3, "frag7-4-3"); }
static void sc_w_frag1x3() { w_frag(0, 1, 3, "frag0-1-3"); }
static void sc_w_frag1x10() { w_frag(0, 1, 10, "frag0-1-10"); }

// Сегментное SDO-чтение (3000 Б, кадры по 251 Б), канал отдаёт по 64 Б с
// одним пустым чтением между порциями — как USB-CDC full-speed
static void sc_w_fragseg() {
  WORD r;
  DWORD rdlen;
  static BYTE buf[4096];
  InitPort(0);
  g_api.SetFunctionTimeout(PORT, 1500);
  Sleep(100);
  TestFragPersist(64, 1);
  rdlen = 0xAAAA;
  memset(buf, 0, sizeof(buf));
  r = g_api.SDOReadData(PORT, 5, 0x2100, 2, &rdlen, buf, 1);
  ApiLog("SDOReadData(0x2100,2) seg, канал 64Б+1 пустой -> %d RDLen=%u", r, rdlen);
  r = g_api.GetFirmwareVersion(PORT, (WORD *)&rdlen, 1);
  ApiLog("GetFirmwareVersion после -> %d", r);
  Shutdown();
}

// w_cancelfail: отмена не записалась ВНУТРИ циклов SDOWriteData (обе ветки)
static void sc_w_cancelfail() {
  InitPort(0);
  TMO;
  WtInit();
  g_cfg.parenDefer = true;
  // а) pre-check: запись ждёт с '('; отмена из pre-check-цикла не записалась -> 39
  g_cfg.processing[0x11] = true;
  (void)WCall("a-nb", 0x4001, 0, 4, 0);  // -> 41, '(' в записи
  Sleep(50);
  g_cfg.failWrite[0x60] = 1;
  (void)WCall("a-nb-pre", 0x4001, 0, 4, 0);  // '(' -> отмена FAIL -> 39
  // б) блок-цикл: отмена за командой проходит, отмена из цикла — нет -> 39
  g_cfg.processing[0x11] = true;
  g_cfg.failWriteAfter[0x60] = 1;
  g_cfg.failWrite[0x60] = 1;
  (void)WCall("b-blk", 0x4002, 1, 4, 1);  // -> 39
  // в) то же в block-режиме pre-check
  g_cfg.processing[0x11] = true;
  (void)WCall("c-nb", 0x4003, 2, 4, 0);  // -> 41
  Sleep(50);
  g_cfg.failWrite[0x60] = 1;
  (void)WCall("c-blk-pre", 0x4003, 2, 4, 1);  // -> 39
  Shutdown();
}

// x_oob_cancel: класс без кадра отмены (0x3A) — CancelRequest сбрасывает запись
// по формуле g_pdo; Cobid > 0x7FF выводит индекс за границу таблицы реконструкции
static void sc_x_oob_cancel() {
  WORD r;
  InitPort(0);
  TMO;
  r = g_api.PDOInhibitTime(PORT, 0x0200, 10, 1);
  ApiLog("PDOInhibitTime(cob=0x0200) -> %d", r);
  r = g_api.PDOInhibitTime(PORT, 0x0700, 10, 1);
  ApiLog("PDOInhibitTime(cob=0x0700) -> %d", r);
  r = g_api.PDOInhibitTime(PORT, 0x0900, 10, 1);
  ApiLog("PDOInhibitTime(cob=0x0900) -> %d", r);
  r = g_api.PDOInhibitTime(PORT, 0x1000, 10, 1);
  ApiLog("PDOInhibitTime(cob=0x1000) -> %d", r);
  r = g_api.PDOInhibitTime(PORT, 0xFF00, 10, 1);
  ApiLog("PDOInhibitTime(cob=0xFF00) -> %d", r);
  r = g_api.GetFirmwareVersion(PORT, (WORD *)&r, 1);
  ApiLog("GetFirmwareVersion после -> %d", r);
  Shutdown();
}

//---------------------------------------------------------------------------//
// Реестр сценариев
//---------------------------------------------------------------------------//
const Scenario g_scenarios[] = {
    {"init", sc_init},
    {"sdo_rw", sc_sdo_rw},
    {"sdo_processing", sc_sdo_processing},
    {"sdo_timeout", sc_sdo_timeout},
    {"seg_read", sc_seg_read},
    {"pdo_fast", sc_pdo_fast},
    {"pdo_info", sc_pdo_info},
    {"node_mgmt", sc_node_mgmt},
    {"pdo_config", sc_pdo_config},
    {"sync_misc", sc_sync_misc},
    {"events", sc_events},
    {"ctx2", sc_ctx2},  // smoke изоляции контекстов (только ctx-API)
    {"slave_resp", sc_slave_resp},
    {"eds", sc_eds},
    {"err_paths", sc_err_paths},
    // из фирменной утилиты CPMUtility.exe (docs/utility_scenarios.md)
    {"u_connect", sc_u_connect},
    {"u_scan", sc_u_scan},
    {"u_addnode", sc_u_addnode},
    {"u_slave_test", sc_u_slave_test},
    {"u_nmt", sc_u_nmt},
    {"u_sync_emcy", sc_u_sync_emcy},
    {"u_pdo_edit", sc_u_pdo_edit},
    {"u_isr_queue", sc_u_isr_queue},
    {"u_eds", sc_u_eds},
    {"u_sdo_tab", sc_u_sdo_tab},
    {"u_device_io", sc_u_device_io},
    {"u_pm_meter", sc_u_pm_meter},
    {"u_pm_thread", sc_u_pm_thread},
    // [verify] целевые сценарии SDOWriteData (проверка точности реконструкции)
    {"w_ok", sc_w_ok},
    {"w_abort", sc_w_abort},
    {"w_status_err", sc_w_status_err},
    {"w_long", sc_w_long},
    {"w_stzero", sc_w_stzero},
    {"w_stzero_deep", sc_w_stzero_deep},
    {"w_short3", sc_w_short3},
    {"w_short3_deep", sc_w_short3_deep},
    {"w_short4_deep", sc_w_short4_deep},
    {"w_short5_deep", sc_w_short5_deep},
    {"w_short6_deep", sc_w_short6_deep},
    {"w_flow_paren", sc_w_flow_paren},
    {"w_writefail", sc_w_writefail},
    {"w_tdlen", sc_w_tdlen},
    {"w_tdlen504", sc_w_tdlen504},
    {"w_tdlen600", sc_w_tdlen600},
    {"w_tdlen1000", sc_w_tdlen1000},
    {"w_tdlen65535", sc_w_tdlen65535},
    {"w_tdlen65540", sc_w_tdlen65540},
    {"w_frag_ctrl", sc_w_frag_ctrl},
    {"w_frag7", sc_w_frag7},
    {"w_frag1x3", sc_w_frag1x3},
    {"w_frag1x10", sc_w_frag1x10},
    {"w_fragseg", sc_w_fragseg},
    {"x_oob_cancel", sc_x_oob_cancel},
    {"w_cancelfail", sc_w_cancelfail},
};
const int g_scenarioCount = (int)(sizeof(g_scenarios) / sizeof(g_scenarios[0]));
