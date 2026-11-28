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
#define TMO  g_api.SetFunctionTimeout(PORT, 400)    // ускорить сценарии таймаута

//---------------------------------------------------------------------------//
// Хелперы логирования
//---------------------------------------------------------------------------//

static void InitPort(BYTE node)
{
    WORD r = g_api.InitMaster(PORT, node, 3, 1);
    ApiLog("InitMaster(%d, node=%d, baud=3, block=1) -> %d", PORT, node, r);
}

static void Shutdown(void)
{
    WORD r = g_api.ShutdownMaster(PORT);
    ApiLog("ShutdownMaster(%d) -> %d", PORT, r);
}

//---------------------------------------------------------------------------//
// S1. init: рукопожатие, инициализация, базовые запросы
//---------------------------------------------------------------------------//
static void sc_init()
{
    WORD r, ver;
    BYTE mode = 0;
    ver = 0;

    r = g_api.GetVersion();
    ApiLog("GetVersion() -> %d", r);

    InitPort(0);
    InitPort(0);                    // повторный вызов — ранний выход, без TX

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
static void sc_sdo_rw()
{
    WORD r, rlen16;
    DWORD rdlen, tdlen;
    BYTE buf[1100];
    BYTE wdata[4] = {0xDE, 0xAD, 0xBE, 0xEF};

    InitPort(0);
    TMO;

    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
    ApiLog("SDOReadData(0x0A00,1) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x1017, 0, &rdlen, buf, 1);
    ApiLog("SDOReadData(0x1017,0) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x2000, 1, &rdlen, buf, 1);       // abort от устройства
    ApiLog("SDOReadData(0x2000,1) abort -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

    rdlen = 0xAAAA; rlen16 = 0xAAAA; memset(buf, 0xCC, sizeof(buf));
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
static void sc_sdo_processing()
{
    WORD r;
    DWORD rdlen;
    BYTE buf[1100];

    InitPort(0);
    TMO;

    g_cfg.processing[0x10] = true;                  // первый 0x10 -> '('
    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
    ApiLog("SDOReadData after'(' -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 0);       // non-block
    ApiLog("SDOReadData(block=0) -> %d RDLen=%u", r, rdlen);
    Sleep(200);
    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);       // дослов принятых
    ApiLog("SDOReadData(block=1 after) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

    Shutdown();
}

//---------------------------------------------------------------------------//
// S4. sdo_timeout: устройство молчит -> CPM_Timeout
//---------------------------------------------------------------------------//
static void sc_sdo_timeout()
{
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
    st = 0xAA;                                    // не оставляем мусор стека в логе
    r = g_api.GetPDOLastData(PORT, 0x185, &cnt, &st, buf, 1);
    ApiLog("GetPDOLastData silent -> %d isNew=%d dlen=%d", r, cnt, st);

    Shutdown();
}

//---------------------------------------------------------------------------//
// S5. seg_read: сегментированное чтение 3000 Б + SDOReadFile (+ запуск стека)
//---------------------------------------------------------------------------//
static void sc_seg_read()
{
    WORD r;
    DWORD rdlen;
    BYTE buf[4096];

    InitPort(0);
    g_api.SetFunctionTimeout(PORT, 1500);

    // «прогрев» стека: data[0] сегментного вызова остаётся от предыдущего (0x43)
    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadData(PORT, 5, 0x0A00, 1, &rdlen, buf, 1);
    ApiLog("SDOReadData warmup -> %d RDLen=%u", r, rdlen);

    rdlen = 0xAAAA;
    r = g_api.SDOReadData(PORT, 5, 0x2100, 2, &rdlen, buf, 1);       // 3000 Б -> .seg файл
    ApiLog("SDOReadData(0x2100,2) seg -> %d RDLen=%u", r, rdlen);

    rdlen = 0; memset(buf, 0, sizeof(buf));
    r = g_api.SDOReadFile(PORT, 5, 0x2100, 2, 0, 3000, &rdlen, buf);
    ApiLog("SDOReadFile(0,3000) -> %d RDLen=%u RData=[%s]", r, rdlen, HexStr(buf, rdlen ? (int)rdlen : 0));

    rdlen = 0; memset(buf, 0, sizeof(buf));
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
static void sc_pdo_fast()
{
    WORD r, dlen;
    BYTE buf[1100];
    BYTE data[4] = {0x11, 0x22, 0x33, 0x44};
    BYTE fdata[4] = {0x55, 0x66, 0x77, 0x88};

    InitPort(0);
    TMO;

    r = g_api.PDOWrite(PORT, 0x185, 2, 4, data, 1);
    ApiLog("PDOWrite(0x185,off=2,4B) -> %d", r);

    r = g_api.PDOWrite_Fast(PORT, 0x185, 2, 4, fdata);               // [№2] DLen/Offset в кадре
    ApiLog("PDOWrite_Fast(0x185,off=2,4B) -> %d", r);

    dlen = 0xAA; memset(buf, 0, sizeof(buf));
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
static void sc_pdo_info()
{
    WORD r, pdono, evt, ids[16];
    BYTE rxtx, txtype, entrycnt, cnt, isnew[32], dlen[32], data[512];
    DWORD map[8];
    WORD cobs[3] = {0x185, 0x205, 0x385};
    int i;

    InitPort(0);
    TMO;

    pdono = 0xAA; rxtx = 0xAA; txtype = 0xAA; evt = 0xAAAA; entrycnt = 0xAA;
    memset(map, 0xBB, sizeof(map));
    r = g_api.GetPDOMapInfo(PORT, 0x185, &pdono, &rxtx, &txtype, &evt, &entrycnt, map, 1);
    ApiLog("GetPDOMapInfo(0x185) -> %d PDONo=%d RxTx=%d TxType=%d ET=%d Cnt=%d Map=[%s]",
           r, pdono, rxtx, txtype, evt, entrycnt,
           HexStr((BYTE *)map, entrycnt != 0xAA && entrycnt ? entrycnt * 4 : 0));   // [№1] таймаут

    isnew[0] = 0xAA; dlen[0] = 0xAA; memset(data, 0xCC, sizeof(data));
    r = g_api.GetPDOLastData(PORT, 0x185, &isnew[0], &dlen[0], data, 1);
    ApiLog("GetPDOLastData(0x185) -> %d isNew=%d DLen=%u Data=[%s]",
           r, isnew[0], dlen[0], HexStr(data, dlen[0] != 0xAA && dlen[0] ? dlen[0] : 0));

    isnew[0] = 0xAA; dlen[0] = 0xAA; memset(data, 0xCC, sizeof(data));
    r = g_api.GetPDOLastData(PORT, 0x186, &isnew[0], &dlen[0], data, 1);   // нет данных (FF)
    ApiLog("GetPDOLastData(0x186 empty) -> %d isNew=%d DLen=%u", r, isnew[0], dlen[0]);

    memset(isnew, 0xAA, sizeof(isnew)); memset(dlen, 0xAA, sizeof(dlen));
    memset(data, 0xCC, sizeof(data));
    r = g_api.GetMultiPDOData(PORT, 3, cobs, isnew, dlen, data, 1);
    ApiLog("GetMultiPDOData(3) -> %d isNew=[%d %d %d] dlen=[%d %d %d] Data=[%s]",
           r, isnew[0], isnew[1], isnew[2], dlen[0], dlen[1], dlen[2],
           HexStr(data, r == 0 ? 4 + 5 + 6 : 0));

    r = g_api.SetPDORemotePolling(PORT, 2, cobs, 100, 1);
    ApiLog("SetPDORemotePolling(2,100ms) -> %d", r);

    cnt = 0xAA; memset(ids, 0xCC, sizeof(ids));
    r = g_api.GetRxPDOID(PORT, 5, &cnt, ids, 1);
    ApiLog("GetRxPDOID -> %d cnt=%d ids=[%s]", r, cnt, HexStr((BYTE *)ids, cnt != 0xAA && cnt ? cnt * 2 : 0));

    cnt = 0xAA; memset(ids, 0xCC, sizeof(ids));
    r = g_api.GetTxPDOID(PORT, 5, &cnt, ids, 1);
    ApiLog("GetTxPDOID -> %d cnt=%d ids=[%s]", r, cnt, HexStr((BYTE *)ids, cnt != 0xAA && cnt ? cnt * 2 : 0));

    (void)i;
    Shutdown();
}

//---------------------------------------------------------------------------//
// S8. node_mgmt: сканирование, AddNode (в т.ч. pre-check [№8]), NMT, удаление
//---------------------------------------------------------------------------//
static void sc_node_mgmt()
{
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

    r = g_api.AddNode(PORT, 8, 1, 50, 300, 0);                       // non-block: запрос в полёте
    ApiLog("AddNode(8,block=0) -> %d", r);
    r = g_api.AddNode(PORT, 8, 1, 50, 300, 1);                       // pre-check: дождаться
    ApiLog("AddNode(8,block=1 pending) -> %d", r);

    g_cfg.addNodeProcessing = true;                                  // '(' без завершения
    r = g_api.AddNode(PORT, 9, 2, 50, 300, 0);                       // [№8] TX + '('
    ApiLog("AddNode(9,block=0 proc) -> %d", r);
    Sleep(100);
    r = g_api.AddNode(PORT, 9, 2, 50, 300, 1);                       // pre-check -> Processing -> cancel+выход
    ApiLog("AddNode(9,block=1 after'(') -> %d", r);
    r = g_api.AddNode(PORT, 9, 2, 50, 300, 1);                       // догоняем досланные данные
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
static void sc_pdo_config()
{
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
static void sc_sync_misc()
{
    WORD r, i;
    WORD cob[5];
    WORD tmo[5];
    DWORD tms[5];
    BYTE st[4];

    InitPort(0);
    TMO;

    r = g_api.SendSYNCMsg(PORT, 0x80, 100, 5, 1);
    ApiLog("SendSYNCMsg(0x80,100,5) -> %d", r);

    memset(cob, 0xAA, sizeof(cob)); memset(tmo, 0xBB, sizeof(tmo)); memset(tms, 0xCC, sizeof(tms));
    r = g_api.GetCyclicSYNCInfo(PORT, cob, tmo, tms, 1);
    ApiLog("GetCyclicSYNCInfo -> %d cob=[%04x %04x %04x] tmo=[%d %d] tms=[%u %u]",
           r, cob[0], cob[1], cob[2], tmo[0], tmo[1], tms[0], tms[1]);

    memset(st, 0xAA, sizeof(st));
    r = g_api.GetCANStatus(PORT, st);
    ApiLog("GetCANStatus -> %d status=[%d %d]", r, st[0], st[1]);
    r = g_api.GetCANStatus(PORT, st);                                // перезапуск без pre-check [№7]
    ApiLog("GetCANStatus again -> %d status=[%d %d]", r, st[0], st[1]);

    r = g_api.MasterSendBootupMsg(PORT, 1);                          // [№5] ответ теряется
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
    r = g_api.InstallReadSDOISR(PORT, DummyISR);                     // slave-ISR при node=0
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
static BYTE EV_EMCY[]   = {0x40, 0x00, 0x00, EVTM_EMCY, 1, 2, 3, 4, 5, 6, 7, 8, 3};
static BYTE EV_NMT[]    = {0x40, 0x00, 0x00, EVTM_NMTERR, 3, 2};
static BYTE EV_RSDO[]   = {0x40, 0x00, 0x00, EVTM_READSDO, 0x00, 0x05, 0x60, 1};
// WSDO: [len=5][d0 (геттером пропускается)][ih][il][sub][WData] — всего 5 байт данных
static BYTE EV_WSDO[]   = {0x40, 0x00, 0x00, EVTM_WRITESDO, 5, 0x00, 0x05, 0x60, 2, 0xAA};
static BYTE EV_RPDO[]   = {0x40, 0x00, 0x00, EVTM_REMOTEPDO, 0x85, 0x03};
static BYTE EV_XPDO[]   = {0x40, 0x00, 0x00, EVTM_RXPDO, 0x05, 0x02, 3, 0xDE, 0xAD, 0xBE};

static void PushEvent(BYTE *p, int n)
{
    // очередь событий устройства: сработает перед ответом на триггерный класс
    g_cfg.triggerCls = 0x09;
    TestQueueEvent(p, n);
}

static void sc_events()
{
    WORD r, idx, cob;
    BYTE port, node, mode, sub, wlen, data[16];
    int i;

    InitPort(0);
    TMO;

    PushEvent(EV_BOOTUP, sizeof(EV_BOOTUP));
    PushEvent(EV_EMCY,   sizeof(EV_EMCY));
    PushEvent(EV_NMT,    sizeof(EV_NMT));
    PushEvent(EV_RSDO,   sizeof(EV_RSDO));
    PushEvent(EV_WSDO,   sizeof(EV_WSDO));
    PushEvent(EV_RPDO,   sizeof(EV_RPDO));
    PushEvent(EV_XPDO,   sizeof(EV_XPDO));

    memset(data, 0xCC, sizeof(data));
    r = g_api.GetNodeList(PORT, data, 1);                            // триггер: события перед ответом
    ApiLog("GetNodeList(trigger) -> %d list=[%s]", r, HexStr(data, 16));
    Sleep(300);                                                      // RX-поток разобрал события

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
    ApiLog("GetMasterWriteSDOEvent -> %d port=%d idx=0x%04x sub=%d len=%d d=[%s]",
           r, port, idx, sub, wlen, HexStr(data, wlen != 0xAA && wlen ? wlen : 0));
    r = g_api.GetMasterWriteSDOEvent(&port, &idx, &sub, &wlen, data);
    ApiLog("GetMasterWriteSDOEvent(empty) -> %d", r);

    cob = 0xAAAA;
    r = g_api.GetMasterRemotePDOEvent(&port, &cob);
    ApiLog("GetMasterRemotePDOEvent -> %d port=%d cob=0x%04x", r, port, cob);
    r = g_api.GetMasterRemotePDOEvent(&port, &cob);
    ApiLog("GetMasterRemotePDOEvent(empty) -> %d", r);

    wlen = 0xAA;
    r = g_api.GetMasterRxPDOEvent(&port, &cob, &wlen, data);
    ApiLog("GetMasterRxPDOEvent -> %d port=%d cob=0x%04x len=%d d=[%s]",
           r, port, cob, wlen, HexStr(data, wlen != 0xAA && wlen ? wlen : 0));
    r = g_api.GetMasterRxPDOEvent(&port, &cob, &wlen, data);
    ApiLog("GetMasterRxPDOEvent(empty) -> %d", r);

    memset(data, 0xCC, sizeof(data)); wlen = 0xAA;
    r = g_api.ReadLastEMCY(PORT, 5, &wlen, data, 1);
    ApiLog("ReadLastEMCY -> %d isNew=%d data=[%s]", r, wlen, HexStr(data, 8));

    g_api.InstallEMCYISR(PORT, DummyISR);                            // ISR форсирует isNew=0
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
static void sc_slave_resp()
{
    WORD r, idx, cob;
    BYTE port, sub, len, data[16];
    BYTE resp[4] = {1, 2, 3, 4};
    BYTE pdata[4] = {0xA1, 0xA2, 0xA3, 0xA4};

    InitPort(5);                                                     // slave-режим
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

    r = g_api.ResponseMasterSDO(PORT, 0, 0x2000, 1, 4, resp);        // read-ответ
    ApiLog("ResponseMasterSDO(read,4B) -> %d", r);
    r = g_api.ResponseMasterSDO(PORT, 1, 0x2000, 1, 4, resp);        // write-ответ
    ApiLog("ResponseMasterSDO(write,4B) -> %d", r);
    r = g_api.ResponseMasterSDO(PORT, 0, 0x2000, 1, 0, resp);        // Len=0 -> CPM_DataLenErr
    ApiLog("ResponseMasterSDO(read,len=0) -> %d", r);
    r = g_api.ResponseMasterPDO(PORT, 0x185, 4, pdata);
    ApiLog("ResponseMasterPDO(0x185,4B) -> %d", r);

    (void)idx; (void)cob;
    Shutdown();
}

//---------------------------------------------------------------------------//
// S13. eds: конфигурация по РЕАЛЬНЫМ EDS-файлам (eds/, копируются драйвером
// в рабочий каталог) + «липкий» путь/статус [№10]. Порядок важен: путь без
// NUL накапливает мусор, поэтому сначала короткое имя (MK523.eds), затем
// длинное (GCAN), затем короткое bad.eds (портится буфер), затем повтор.
//---------------------------------------------------------------------------//
static void WriteFile2(const char *name, const char *content)
{
    FILE *f = fopen(name, "w");
    if (!f) return;
    fputs(content, f);
    fclose(f);
}

static void sc_eds()
{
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

    r = g_api.EDS_Load(PORT, 5, (char *)"bad.eds", 50, 300, 1);      // путь портится остатком [№10]
    ApiLog("EDS_Load(bad) -> %d", r);

    r = g_api.EDS_Load(PORT, 5, (char *)"GCAN-4056-230811.eds", 50, 300, 1);
    ApiLog("EDS_Load(GCAN again) -> %d", r);                         // липкий статус

    Shutdown();
}

//---------------------------------------------------------------------------//
// S14. err_paths: вызовы до/после инициализации, неверный порт
//---------------------------------------------------------------------------//
static void sc_err_paths()
{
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

    r = g_api.InitMaster(0, 0, 3, 1);                                // порт 0
    ApiLog("InitMaster(port=0) -> %d", r);

    InitPort(0);
    Shutdown();

    r = g_api.ShutdownMaster(PORT);
    ApiLog("ShutdownMaster(twice) -> %d", r);

    ver = 0xAAAA;
    r = g_api.GetFirmwareVersion(PORT, &ver, 1);
    ApiLog("GetFirmwareVersion(after shutdown) -> %d ver=0x%04x", r, ver);
}

//---------------------------------------------------------------------------//
// Реестр сценариев
//---------------------------------------------------------------------------//
const Scenario g_scenarios[] = {
    { "init",         sc_init },
    { "sdo_rw",       sc_sdo_rw },
    { "sdo_processing", sc_sdo_processing },
    { "sdo_timeout",  sc_sdo_timeout },
    { "seg_read",     sc_seg_read },
    { "pdo_fast",     sc_pdo_fast },
    { "pdo_info",     sc_pdo_info },
    { "node_mgmt",    sc_node_mgmt },
    { "pdo_config",   sc_pdo_config },
    { "sync_misc",    sc_sync_misc },
    { "events",       sc_events },
    { "slave_resp",   sc_slave_resp },
    { "eds",          sc_eds },
    { "err_paths",    sc_err_paths },
};
const int g_scenarioCount = (int)(sizeof(g_scenarios) / sizeof(g_scenarios[0]));
