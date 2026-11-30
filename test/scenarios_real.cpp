// scenarios_real.cpp — дифференциальные сценарии на РЕАЛЬНОМ железе:
// адаптер I-7565-CPM (COM-порт хоста) + CANopen-узел (GCAN-4056).
//
// Включаются флагом --real: каркас не подменяет COM-порт, DLL работает
// с настоящим адаптером. Реестр здесь свой (g_realScenarios) и ищется
// только в режиме --real — мочные сценарии к железу не допускаются.
//
// Сценарий r_probe находит скорость шины и node-id узла; найденные
// значения runner передаёт остальным через --baud/--node. Всё, что
// изменяет узел, делается по схеме stash/restore: исходные значения
// объектов читаются до и пишутся обратно после, чтобы прогон оригинала
// и прогон реконструкции начинались в одинаковом состоянии узла
// (иначе сравнение ловит не различия DLL, а след предыдущего прогона).
//
// Объекты GCAN-4056 (по eds/GCAN-4056-230811.eds): 1 RPDO (COB node+0x200,
// тип 255, маппинг 0x2010:05 — выход), 1 TPDO (COB node+0x180, тип 255,
// inhibit 50, маппинг 0x2010:01 — вход), heartbeat по умолчанию выключен.
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "harness.h"

//---------------------------------------------------------------------------//
// Хелперы
//---------------------------------------------------------------------------//

// После ShutdownMaster (и закрытия процесса) адаптеру/FTDI-драйверу нужно
// время: мгновенный re-open проходит, но рукопожатие "$00M" остаётся без
// ответа (у оригинала при этом «возвращается» случайный остаток AX — у нас
// явный 14). Поэтому между закрытием и следующим Init — пауза и повторы.
// Число попыток в лог не пишется, только итоговый код.
static WORD InitRetry(int tries)
{
    WORD r = 1;
    int i;
    for (i = 0; i < tries; i++) {
        if (i) Sleep(300);
        r = g_api.InitMaster(g_com, 0, g_baud, 1);
        if (r == 0) break;
    }
    return r;
}

// инициализация мастера; таймаут 3000 — скан силами адаптера занимает время
static void RInit(void)
{
    WORD r;
    Sleep(300);                                        // осадка после предыдущего процесса
    r = InitRetry(5);
    ApiLog("InitMaster(%d, node=0, baud=%d, block=1) -> %d", g_com, g_baud, r);
    g_api.SetFunctionTimeout(g_com, 3000);
}

static void RShutdown(void)
{
    WORD r = g_api.ShutdownMaster(g_com);
    ApiLog("ShutdownMaster(%d) -> %d", g_com, r);
}

// SDO-чтение с логом; буфер заполняется 0xCC до вызова (видно, сколько DLL вернула)
static void SdoRead(const char *what, BYTE node, WORD idx, BYTE sub, BYTE *buf, DWORD bufsz)
{
    DWORD len = 0;
    WORD r;
    memset(buf, 0xCC, bufsz);
    r = g_api.SDOReadData(g_com, node, idx, sub, &len, buf, 1);
    ApiLog("SDORead %s (0x%04X:%d) -> %d RDLen=%u data=[%s]", what, idx, sub, r, len,
           (r == 0 || r == 25) && len <= bufsz ? HexStr(buf, (int)len) : "");
}

// SDO-запись с логом (экспедиционная, до 4 значащих байт в tdata[8])
static void SdoWrite(const char *what, BYTE node, WORD idx, BYTE sub, DWORD len, const BYTE *v)
{
    BYTE tdata[8], rdata[64];
    WORD rlen = 0, r;
    memset(tdata, 0, sizeof(tdata));
    memcpy(tdata, v, len < 8 ? len : 8);
    memset(rdata, 0xCC, sizeof(rdata));
    r = g_api.SDOWriteData(g_com, node, idx, sub, len, tdata, &rlen, rdata, 1);
    ApiLog("SDOWrite %s (0x%04X:%d,%uB,[%s]) -> %d RDLen=%u RData=[%s]", what, idx, sub, len,
           HexStr(tdata, (int)(len < 8 ? len : 8)), r, rlen,
           (r == 0 || r == 25) && rlen <= sizeof(rdata) ? HexStr(rdata, rlen) : "");
}

// stash/restore: до изменения — чтение, после — запись того же значения.
// Назад пишется ровно то, что устройство реально отдало (вплоть до байта):
// короткое чтение или отказ — не повод записывать в живой узел мусор буфера.
static BYTE  s_stash[16][8];
static WORD  s_stashIdx[16];
static BYTE  s_stashSub[16];
static DWORD s_stashLen[16];   // байт реально прочитано; 0 — читать не удалось, не восстанавливать
static int   s_stashN;

static void Stash(const char *what, WORD idx, BYTE sub, DWORD want)
{
    BYTE buf[8];
    DWORD got = 0;
    WORD r;
    if (s_stashN >= 16) return;
    (void)want;
    memset(buf, 0xCC, sizeof(buf));
    r = g_api.SDOReadData(g_com, g_node, idx, sub, &got, buf, 1);
    ApiLog("Stash %s (0x%04X:%d) -> %d RDLen=%u data=[%s]", what, idx, sub, r, got,
           r == 0 && got <= sizeof(buf) ? HexStr(buf, (int)got) : "");
    s_stashIdx[s_stashN] = idx;
    s_stashSub[s_stashN] = sub;
    s_stashLen[s_stashN] = (r == 0 && got <= sizeof(buf)) ? got : 0;
    memcpy(s_stash[s_stashN], buf, s_stashLen[s_stashN] < 8 ? s_stashLen[s_stashN] : 8);
    s_stashN++;
}

static void StashRestore(void)
{
    int i;
    for (i = 0; i < s_stashN; i++)
        if (s_stashLen[i])
            SdoWrite("restore", g_node, s_stashIdx[i], s_stashSub[i], s_stashLen[i], s_stash[i]);
    s_stashN = 0;
}

// младший node-id в карте скана (бит j байта i = узел 8*i+j); 0 — карта пуста
static WORD ScanFirstNode(const BYTE *list)
{
    int i, j;
    for (i = 0; i < 16; i++)
        for (j = 0; j < 8; j++)
            if ((list[i] & (1 << j)) && i * 8 + j >= 1)
                return (WORD)(i * 8 + j);
    return 0;
}

//---------------------------------------------------------------------------//
// R1. r_probe: перебор скоростей CAN, поиск узла.
//
//     Порядок — по УБЫВАНИЮ (7 = 1 Мбит → 0 = 10k): прошивки многих узлов
//     (в т.ч. GCAN-4056) не выходят из bus-off автоматически, и узел,
//     «обстрелянный» кадрами неверных скоростей, глохнет до перезапуска
//     питания. Высокие скорости, на которых живёт большинство современных
//     узлов, проверяются первыми. Ранний выход — по непустой карте скана
//     (rc=0 с пустой картой = «узлов нет»). Runner разбирает лог.
//---------------------------------------------------------------------------//
static void sc_r_probe()
{
    BYTE list[16], baud;
    WORD r, node;

    ApiLog("GetVersion -> %d", g_api.GetVersion());
    for (baud = 8; baud-- > 0;) {
        Sleep(300);                                    // осадка после предыдущего закрытия
        r = InitRetry(5);
        ApiLog("InitMaster(baud=%d) -> %d", baud, r);
        // скан выполняет сам адаптер и занимает больше 300 мс; пауза перед
        // сканом даёт узлам выйти из error-passive после смены скорости
        Sleep(1000);
        g_api.SetFunctionTimeout(g_com, 3000);
        memset(list, 0xAA, sizeof(list));
        r = g_api.ScanNode(g_com, 1, 127, list, 1);
        ApiLog("ScanNode(1,127 baud=%d) -> %d list=[%s]", baud, r, HexStr(list, 16));
        node = (r == 0) ? ScanFirstNode(list) : 0;
        if (node) {
            memset(list, 0xAA, sizeof(list));
            r = g_api.ScanNode(g_com, 0, 0, list, 1);
            ApiLog("ScanNode(0,0 baud=%d) -> %d list=[%s]", baud, r, HexStr(list, 16));
            r = g_api.ShutdownMaster(g_com);
            ApiLog("ShutdownMaster -> %d", r);
            break;
        }
        memset(list, 0xAA, sizeof(list));
        r = g_api.ScanNode(g_com, 0, 0, list, 1);
        ApiLog("ScanNode(0,0 baud=%d) -> %d list=[%s]", baud, r, HexStr(list, 16));
        r = g_api.ShutdownMaster(g_com);
        ApiLog("ShutdownMaster -> %d", r);
        Sleep(400);                                    // пауза до следующего re-open
    }
}

//---------------------------------------------------------------------------//
// R2. r_info: версия/прошивка/режимы мастера, статус CAN, BootUp-квирк [№1]
//---------------------------------------------------------------------------//
static void sc_r_info()
{
    WORD r, ver;
    BYTE mode, mode0, st;

    ApiLog("GetVersion -> %d", g_api.GetVersion());
    RInit();

    ver = 0;
    r = g_api.GetFirmwareVersion(g_com, &ver, 1);
    ApiLog("GetFirmwareVersion -> %d ver=%d", r, ver);

    mode0 = 0xAA;                                      // исходный режим мастера
    r = g_api.GetMasterMode(g_com, &mode0, 1);
    ApiLog("GetMasterMode -> %d mode=%d", r, mode0);
    r = g_api.SetMasterMode(g_com, 1, 1);
    ApiLog("SetMasterMode(1) -> %d", r);
    mode = 0xAA;
    r = g_api.GetMasterMode(g_com, &mode, 1);
    ApiLog("GetMasterMode -> %d mode=%d", r, mode);
    r = g_api.SetMasterMode(g_com, mode0, 1);          // вернуть исходный
    ApiLog("SetMasterMode(%d) -> %d", mode0, r);
    mode = 0xAA;
    r = g_api.GetMasterMode(g_com, &mode, 1);
    ApiLog("GetMasterMode -> %d mode=%d", r, mode);

    // байты статуса — счётчики ошибок CAN-контроллера адаптера: они могут
    // легально отличаться между прогонами (ретрансмиссии на чужой скорости
    // в r_probe), поэтому логируется только код возврата
    st = 0xAA;
    r = g_api.GetCANStatus(g_com, &st);
    ApiLog("GetCANStatus -> %d", r);

    r = g_api.MasterSendBootupMsg(g_com, 1);           // нет кадра отмены -> 13 [№1]
    ApiLog("MasterSendBootupMsg -> %d", r);
    r = g_api.DelayAndResponseTimeout(g_com, 0, 0, 200, 1);
    ApiLog("DelayAndResponseTimeout(node=0,0,200) -> %d", r);

    RShutdown();
    r = g_api.ShutdownMaster(g_com);
    ApiLog("ShutdownMaster(twice) -> %d", r);
}

//---------------------------------------------------------------------------//
// R3. r_scan: скан и список узлов на найденной скорости
//---------------------------------------------------------------------------//
static void sc_r_scan()
{
    BYTE list[16];
    WORD r;

    RInit();
    memset(list, 0xAA, sizeof(list));
    r = g_api.ScanNode(g_com, 0, 0, list, 1);
    ApiLog("ScanNode(0,0) -> %d list=[%s]", r, HexStr(list, 16));
    memset(list, 0xAA, sizeof(list));
    r = g_api.GetNodeList(g_com, list, 1);
    ApiLog("GetNodeList -> %d list=[%s]", r, HexStr(list, 16));
    RShutdown();
}

//---------------------------------------------------------------------------//
// R4. r_sdo: словарь объектов GCAN-4056, несуществующий объект, запись в RO,
//     запись того же значения в 0x1017, SDOAbortTransmit, SDOReadFile-квирк
//---------------------------------------------------------------------------//
static void sc_r_sdo()
{
    BYTE buf[8], hb[2];
    DWORD len, rdlen;
    WORD r;

    RInit();

    SdoRead("DeviceType",   g_node, 0x1000, 0, buf, sizeof(buf));
    SdoRead("DevName",      g_node, 0x1008, 0, buf, sizeof(buf));
    SdoRead("VendorID",     g_node, 0x1018, 1, buf, sizeof(buf));
    SdoRead("ProductCode",  g_node, 0x1018, 2, buf, sizeof(buf));
    SdoRead("Revision",     g_node, 0x1018, 3, buf, sizeof(buf));
    SdoRead("Serial",       g_node, 0x1018, 4, buf, sizeof(buf));
    SdoRead("SyncCobId",    g_node, 0x1005, 0, buf, sizeof(buf));
    SdoRead("HbProducer",   g_node, 0x1017, 0, buf, sizeof(buf));
    SdoRead("RPDO1Cob",     g_node, 0x1400, 1, buf, sizeof(buf));
    SdoRead("RPDO1Type",    g_node, 0x1400, 2, buf, sizeof(buf));
    SdoRead("TPDO1Cob",     g_node, 0x1800, 1, buf, sizeof(buf));
    SdoRead("TPDO1Type",    g_node, 0x1800, 2, buf, sizeof(buf));
    SdoRead("TPDO1Inhibit", g_node, 0x1800, 3, buf, sizeof(buf));
    SdoRead("TPDO1Event",   g_node, 0x1800, 5, buf, sizeof(buf));
    SdoRead("MapCnt R",     g_node, 0x1600, 0, buf, sizeof(buf));
    SdoRead("Map R1",       g_node, 0x1600, 1, buf, sizeof(buf));
    SdoRead("MapCnt T",     g_node, 0x1A00, 0, buf, sizeof(buf));
    SdoRead("Map T1",       g_node, 0x1A00, 1, buf, sizeof(buf));
    SdoRead("AppEntries",   g_node, 0x2010, 0, buf, sizeof(buf));
    SdoRead("Input16 #0",   g_node, 0x2010, 1, buf, sizeof(buf));
    SdoRead("CfgType",      g_node, 0x2400, 0, buf, sizeof(buf));

    SdoRead("Missing 0x7777", g_node, 0x7777, 0, buf, sizeof(buf)); // abort/таймаут
    SdoWrite("WriteToRO",   g_node, 0x1008, 0, 4, (const BYTE *)"\x30\x30\x30\x30"); // RO -> abort

    len = 0; memset(hb, 0xCC, sizeof(hb));             // запись ТОГО ЖЕ значения 0x1017
    r = g_api.SDOReadData(g_com, g_node, 0x1017, 0, &len, hb, 1);
    ApiLog("SDORead HbProducer for write-back -> %d len=%u", r, len);
    if (r == 0 && len == 2)
        SdoWrite("HbWrite-same", g_node, 0x1017, 0, 2, hb);

    r = g_api.SDOAbortTransmit(g_com, g_node, 0x1000, 0, 0x06090002, 1);
    ApiLog("SDOAbortTransmit -> %d", r);

    rdlen = 0xAAAA;                                    // .seg-файла нет -> 15 [квирк]
    r = g_api.SDOReadFile(g_com, g_node, 0x2100, 2, 0, 100, &rdlen, buf);
    ApiLog("SDOReadFile(missing) -> %d RDLen=%u", r, rdlen);

    RShutdown();
}

//---------------------------------------------------------------------------//
// R5. r_nmt: ЖИВОЙ перевод узла Operational <-> Pre-operational + сбросы.
//     Адаптер принимает NMT только к узлам из своего списка, поэтому сначала
//     AddNode(mode=2 — ручное, без автоконфигурации), в конце RemoveNode.
//     Состояния: Pre-operational (127) после boot-up, Operational (5).
//     Reset Node (129) / Reset Communication (130) перезагружают узел —
//     после паузы на boot-up он возвращается в Pre-operational.
//     Отвергнутый путь (NMT без AddNode -> 9) покрыт в r_pdo/r_sdo.
//---------------------------------------------------------------------------//
static void sc_r_nmt()
{
    BYTE state;
    WORD r;

    RInit();
    r = g_api.AddNode(g_com, g_node, 2, 1, 200, 1);
    ApiLog("AddNode(%d,manual) -> %d", g_node, r);

    // stash ПОСЛЕ AddNode: до добавления адаптер отвечает 9 и значения не прочитать;
    // restore — ДО RemoveNode, чтобы писать в ещё добавленный узел реальные значения
    s_stashN = 0;
    Stash("HbProducer", 0x1017, 0, 2);
    Stash("GuardTime",  0x100C, 0, 2);
    Stash("LifeFactor", 0x100D, 0, 1);
    Stash("HbConsumer", 0x1016, 1, 4);

    state = 0xAA;
    r = g_api.NMTGetState(g_com, g_node, &state, 1);
    ApiLog("NMTGetState -> %d state=%d%s", r, state,
           r == 0 ? (state == 5 ? " Operational" :
                     state == 127 ? " Pre-operational" :
                     state == 4 ? " Stop" : " Unknow") : "");
    r = g_api.NMTChangeState(g_com, g_node, 1, 1);     // Operational
    ApiLog("NMTChangeState(op) -> %d", r);
    Sleep(50);
    state = 0xAA;
    r = g_api.NMTGetState(g_com, g_node, &state, 1);
    ApiLog("NMTGetState -> %d state=%d", r, state);
    r = g_api.NMTChangeState(g_com, g_node, 128, 1);   // Pre-operational
    ApiLog("NMTChangeState(preop) -> %d", r);
    Sleep(50);
    state = 0xAA;
    r = g_api.NMTGetState(g_com, g_node, &state, 1);
    ApiLog("NMTGetState -> %d state=%d", r, state);

    r = g_api.NMTChangeState(g_com, g_node, 129, 1);   // Reset Node: перезагрузка
    ApiLog("NMTChangeState(129 reset node) -> %d", r);
    Sleep(800);                                        // дождаться boot-up
    state = 0xAA;
    r = g_api.NMTGetState(g_com, g_node, &state, 1);
    ApiLog("NMTGetState -> %d state=%d", r, state);
    r = g_api.NMTChangeState(g_com, g_node, 130, 1);   // Reset Communication
    ApiLog("NMTChangeState(130 reset comm) -> %d", r);
    Sleep(800);
    state = 0xAA;
    r = g_api.NMTGetState(g_com, g_node, &state, 1);
    ApiLog("NMTGetState -> %d state=%d", r, state);

    state = 0xAA;
    r = g_api.NMTGetState(g_com, 99, &state, 1);       // узла нет в списке мастера
    ApiLog("NMTGetState(99) -> %d state=%d", r, state);

    StashRestore();
    r = g_api.RemoveNode(g_com, g_node, 1);
    ApiLog("RemoveNode(%d) -> %d", g_node, r);

    RShutdown();
}

//---------------------------------------------------------------------------//
// R6. r_events: реальное событие BootUp после AddNode; очереди событий.
//     AddNode(auto) может писать узлу конфигурацию защиты — stash/restore.
//---------------------------------------------------------------------------//
static void sc_r_events()
{
    BYTE port, node, data[8], mode;
    WORD r;
    int i;

    RInit();

    r = g_api.InstallNMTErrISR(g_com, DummyISR);    ApiLog("InstallNMTErrISR -> %d", r);
    r = g_api.InstallEMCYISR(g_com, DummyISR);      ApiLog("InstallEMCYISR -> %d", r);
    r = g_api.InstallBootUpISR(g_com, DummyISR);    ApiLog("InstallBootUpISR -> %d", r);
    r = g_api.InstallReadSDOISR(g_com, DummyISR);   ApiLog("InstallReadSDOISR -> %d", r);
    r = g_api.InstallWriteSDOISR(g_com, DummyISR);  ApiLog("InstallWriteSDOISR -> %d", r);
    r = g_api.InstallRxPDOISR(g_com, DummyISR);     ApiLog("InstallRxPDOISR -> %d", r);
    r = g_api.InstallRemotePDOISR(g_com, DummyISR); ApiLog("InstallRemotePDOISR -> %d", r);

    g_api.SetFunctionTimeout(g_com, 3000);             // boot-up узла занимает время
    r = g_api.AddNode(g_com, g_node, 1, 1, 200, 1);
    ApiLog("AddNode(%d,auto) -> %d", g_node, r);
    g_api.SetFunctionTimeout(g_com, 1000);

    // stash ПОСЛЕ AddNode: до добавления адаптер отвечает 9 (см. r_nmt);
    // restore в конце — ДО RemoveNode
    s_stashN = 0;
    Stash("HbProducer", 0x1017, 0, 2);
    Stash("GuardTime",  0x100C, 0, 2);
    Stash("LifeFactor", 0x100D, 0, 1);
    Stash("HbConsumer", 0x1016, 1, 4);

    port = 0xAA; node = 0xAA;                          // узел перезагрузился -> BootUp
    for (i = 0; i < 250; i++) {
        r = g_api.GetBootUpNodeAfterAdd(&port, &node);
        if (r == 0) break;
        Sleep(20);
    }
    ApiLog("GetBootUpNodeAfterAdd -> %d port=%d node=%d", r, port, node);
    r = g_api.GetBootUpNodeAfterAdd(&port, &node);
    ApiLog("GetBootUpNodeAfterAdd(again) -> %d", r);

    memset(data, 0xCC, sizeof(data));
    r = g_api.GetEMCYData(&port, &node, data);
    ApiLog("GetEMCYData(empty) -> %d", r);
    mode = 0xAA;
    r = g_api.GetNMTError(&port, &node, &mode);
    ApiLog("GetNMTError(empty) -> %d", r);
    {
        WORD idx = 0xAA; BYTE sub = 0xAA, wlen = 0xAA;
        r = g_api.GetMasterReadSDOEvent(&port, &idx, &sub);
        ApiLog("GetMasterReadSDOEvent(empty) -> %d", r);
        r = g_api.GetMasterWriteSDOEvent(&port, &idx, &sub, &wlen, data);
        ApiLog("GetMasterWriteSDOEvent(empty) -> %d", r);
        r = g_api.GetMasterRemotePDOEvent(&port, &idx);
        ApiLog("GetMasterRemotePDOEvent(empty) -> %d", r);
        r = g_api.GetMasterRxPDOEvent(&port, &idx, &wlen, data);
        ApiLog("GetMasterRxPDOEvent(empty) -> %d", r);
    }
    {
        BYTE isnew = 0xAA;
        r = g_api.ReadLastEMCY(g_com, g_node, &isnew, data, 1);
        ApiLog("ReadLastEMCY -> %d isNew=%d", r, isnew);
    }

    StashRestore();

    r = g_api.RemoveNode(g_com, g_node, 1);
    ApiLog("RemoveNode(%d) -> %d", g_node, r);

    r = g_api.RemoveNMTErrISR(g_com);      ApiLog("RemoveNMTErrISR -> %d", r);
    r = g_api.RemoveEMCYISR(g_com);        ApiLog("RemoveEMCYISR -> %d", r);
    r = g_api.RemoveBootUpISR(g_com);      ApiLog("RemoveBootUpISR -> %d", r);
    r = g_api.RemoveReadSDOISR(g_com);     ApiLog("RemoveReadSDOISR -> %d", r);
    r = g_api.RemoveWriteSDOISR(g_com);    ApiLog("RemoveWriteSDOISR -> %d", r);
    r = g_api.RemoveRxPDOISR(g_com);       ApiLog("RemoveRxPDOISR -> %d", r);
    r = g_api.RemoveRemotePDOISR(g_com);   ApiLog("RemoveRemotePDOISR -> %d", r);

    RShutdown();
}

//---------------------------------------------------------------------------//
// R7. r_pdo: PDO-таблицы узла, установка/настройка PDO на мастере,
//     PDORemote (RTR -> TPDO узла) при Operational, уборка
//---------------------------------------------------------------------------//
static void sc_r_pdo()
{
    BYTE cnt, dlen, isnew, mapinfo[6];
    WORD r, ids[50], cob, pdono, evt;
    BYTE rxtx, txtype, entrycnt;
    DWORD map[8];
    BYTE data[8];

    RInit();

    cnt = 0; memset(ids, 0xCC, sizeof(ids));
    r = g_api.GetRxPDOID(g_com, g_node, &cnt, ids, 1);
    ApiLog("GetRxPDOID -> %d cnt=%d ids=[%s]", r, cnt, r == 0 && cnt <= 50 ? HexStr((BYTE *)ids, cnt * 2) : "");
    cnt = 0; memset(ids, 0xCC, sizeof(ids));
    r = g_api.GetTxPDOID(g_com, g_node, &cnt, ids, 1);
    ApiLog("GetTxPDOID -> %d cnt=%d ids=[%s]", r, cnt, r == 0 && cnt <= 50 ? HexStr((BYTE *)ids, cnt * 2) : "");

    cob = (r == 0 && cnt) ? ids[0] : (WORD)(0x180 + g_node);
    r = g_api.InstallPDO(g_com, g_node, cob, 1, 1, 1); // сторона мастера
    ApiLog("InstallPDO(%d,tpdo,no=1) -> %d", cob, r);

    pdono = 0xAA; rxtx = 0xAA; txtype = 0xAA; evt = 0xAA; entrycnt = 0xAA;
    memset(map, 0xBB, sizeof(map));
    r = g_api.GetPDOMapInfo(g_com, cob, &pdono, &rxtx, &txtype, &evt, &entrycnt, map, 1);
    ApiLog("GetPDOMapInfo(0x%03X) -> %d no=%d RxTx=%d TxType=%d ET=%d Cnt=%d map=[%s]",
           cob, r, pdono, rxtx, txtype, evt, entrycnt,
           r == 0 && entrycnt <= 8 ? HexStr((BYTE *)map, entrycnt * 4) : "");

    r = g_api.PDOTxType(g_com, cob, 255, 1);           // 255 — значение из EDS узла
    ApiLog("PDOTxType(255) -> %d", r);
    r = g_api.PDOEventTimer(g_com, cob, 0, 1);         // 0 — значение из EDS узла
    ApiLog("PDOEventTimer(0) -> %d", r);

    r = g_api.NMTChangeState(g_com, g_node, 1, 1);     // Operational
    ApiLog("NMTChangeState(op) -> %d", r);
    dlen = 0xAA; memset(data, 0xCC, sizeof(data));
    r = g_api.PDORemote(g_com, cob, &dlen, data, 1);   // RTR -> ответ TPDO узла
    ApiLog("PDORemote(0x%03X) -> %d DLen=%u data=[%s]", cob, r, dlen,
           r == 0 && dlen <= sizeof(data) ? HexStr(data, dlen) : "");
    isnew = 0xAA; dlen = 0xAA; memset(data, 0xCC, sizeof(data));
    r = g_api.GetPDOLastData(g_com, cob, &isnew, &dlen, data, 1);
    ApiLog("GetPDOLastData -> %d isNew=%d DLen=%u data=[%s]", r, isnew, dlen,
           r == 0 && isnew != 0 && isnew != 0xFF && dlen <= sizeof(data) ? HexStr(data, dlen) : "");
    r = g_api.NMTChangeState(g_com, g_node, 128, 1);   // Pre-operational (исходное)
    ApiLog("NMTChangeState(preop) -> %d", r);

    r = g_api.RemovePDO(g_com, g_node, cob, 0, 1);     // убрать с мастера
    ApiLog("RemovePDO(entry=0) -> %d", r);

    (void)mapinfo;
    RShutdown();
}

//---------------------------------------------------------------------------//
// R8. r_eds: конфигурация узла по реальному EDS (GCAN-4056), затем полное
//     восстановление исходных объектов. Самый «тяжёлый» сценарий — последним.
//---------------------------------------------------------------------------//
static void sc_r_eds()
{
    WORD r, cob;

    RInit();

    r = g_api.EDS_Load(g_com, g_node, (char *)"GCAN-4056-230811.eds", 15, 200, 1);
    ApiLog("EDS_Load(GCAN,block=1) -> %d", r);

    // stash ПОСЛЕ конфигурации: до неё узел не в списке адаптера и чтения
    // дают 9; restore в конце возвращает узел в это же (после-EDS) состояние.
    // Заводские значения словаря возвращаются перезапуском питания узла.
    s_stashN = 0;
    Stash("SyncCobId",    0x1005, 0, 4);
    Stash("HbProducer",   0x1017, 0, 2);
    Stash("GuardTime",    0x100C, 0, 2);
    Stash("LifeFactor",   0x100D, 0, 1);
    Stash("RPDO1Cob",     0x1400, 1, 4);
    Stash("RPDO1Type",    0x1400, 2, 1);
    Stash("RPDO1Inhibit", 0x1400, 3, 2);
    Stash("RPDO1Event",   0x1400, 5, 2);
    Stash("MapCnt R",     0x1600, 0, 1);
    Stash("Map R1",       0x1600, 1, 4);
    Stash("TPDO1Cob",     0x1800, 1, 4);
    Stash("TPDO1Type",    0x1800, 2, 1);
    Stash("TPDO1Inhibit", 0x1800, 3, 2);
    Stash("TPDO1Event",   0x1800, 5, 2);
    Stash("MapCnt T",     0x1A00, 0, 1);
    Stash("Map T1",       0x1A00, 1, 4);

    cob = 0xAAAA;
    r = g_api.GetSYNCID(g_com, g_node, &cob, 1);
    ApiLog("GetSYNCID -> %d cob=0x%04X", r, cob);
    {
        BYTE cnt;
        WORD ids[50];
        cnt = 0; memset(ids, 0xCC, sizeof(ids));
        r = g_api.GetRxPDOID(g_com, g_node, &cnt, ids, 1);
        ApiLog("GetRxPDOID after EDS -> %d cnt=%d ids=[%s]", r, cnt,
               r == 0 && cnt <= 50 ? HexStr((BYTE *)ids, cnt * 2) : "");
    }

    StashRestore();                                    // узел — в состояние после EDS

    r = g_api.RemoveNode(g_com, g_node, 1);            // прибрать мастер-сторону
    ApiLog("RemoveNode -> %d", r);
    RShutdown();
}

//---------------------------------------------------------------------------//
// R9. r_diag: разовая диагностика шины — сырые байты CAN-статуса адаптера
//     до и после скана. Не для дифференциала (счётчики ошибок контроллера
//     между прогонами легально различаются), а для ручного разбора: по
//     флагам ошибок видно, уходят ли кадры без ACK (обрыв/терминация/выключен
//     узел) или шина неисправна.
//---------------------------------------------------------------------------//
static void sc_r_diag()
{
    BYTE st[4], list[16];
    WORD r;

    RInit();
    memset(st, 0xAA, sizeof(st));
    r = g_api.GetCANStatus(g_com, st);
    ApiLog("GetCANStatus -> %d status=[%02x %02x %02x %02x]", r, st[0], st[1], st[2], st[3]);

    g_api.SetFunctionTimeout(g_com, 3000);
    memset(list, 0xAA, sizeof(list));
    r = g_api.ScanNode(g_com, 1, 127, list, 1);
    ApiLog("ScanNode(1,127) -> %d list=[%s]", r, HexStr(list, 16));

    memset(st, 0xAA, sizeof(st));
    r = g_api.GetCANStatus(g_com, st);
    ApiLog("GetCANStatus after scan -> %d status=[%02x %02x %02x %02x]", r, st[0], st[1], st[2], st[3]);

    RShutdown();
}

//---------------------------------------------------------------------------//
// Реестр сценариев реального железа (в --real ищутся только они)
//---------------------------------------------------------------------------//
const Scenario g_realScenarios[] = {
    { "r_probe",  sc_r_probe },
    { "r_info",   sc_r_info },
    { "r_scan",   sc_r_scan },
    { "r_sdo",    sc_r_sdo },
    { "r_nmt",    sc_r_nmt },
    { "r_events", sc_r_events },
    { "r_pdo",    sc_r_pdo },
    { "r_eds",    sc_r_eds },
    { "r_diag",   sc_r_diag },
};
const int g_realScenarioCount = (int)(sizeof(g_realScenarios) / sizeof(g_realScenarios[0]));
