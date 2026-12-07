//*****************************************************************************
//
//  I7565CPM.cpp - Реконструкция исходного кода I7565CPM.dll (ICP DAS)
//
//  Восстановлено методом реверс-инжиниринга из I7565CPM.dll
//  (x64, PE, ImageBase 0x180000000, FileVersion 2.0.4.0, сборка VS2008/MFC).
//
//  Метод: декомпиляция всех 229 функций (Ghidra 11.3.2) + точечная
//  дизассемблика (capstone) для констант протокола. Оригинал использовал
//  MFC (CWinApp/CString/CFile); здесь чистый Win32 — поведение сохранено.
//
//  Структура файла:
//    §1  Глобальное состояние (карта .data оригинала)
//    §2  Константы протокола (классы команд, маркеры кадров)
//    §3  Низкий уровень: COM-порт, слоты, потоки
//    §4  Хелперы порядка байтов и сборки кадров
//    §5  Ядро команды: WaitResponse / SendMarked / CmdVoid / CmdData
//    §6  Приём: диспетчер кадров, RX-поток
//    §7  CheckResponse / CancelRequest
//    §8  Экспортируемые функции API
//    §9  ISR и очереди событий
//    §10 EDS-конфигуратор
//    §11 DllMain
//
//  =======================  ПРОТОКОЛ COM-ПОРТА  =========================
//
//  Порт открывается на фиксированные 921600 бод (8N1). После открытия
//  посылается ASCII-рукопожатие "$00M\0" и ожидается ответ, начинающийся
//  с "!007565CPM".
//
//  Кадр:  ':' (0x3A) | LEN | PAYLOAD[LEN]     (LEN = длина полезной нагрузки)
//
//  Команда (PC -> устройство):  PAYLOAD = { CLASS, id, параметры... }
//    - 16-битные поля в кадрах КОМАНД передаются little-endian;
//    - в ОТВЕТАХ SDO-чтения индекс идёт big-endian ([idx_hi][idx_lo][sub]).
//  Ответ-статус (устройство -> PC): { CLASS|0x80, id, x, STATUS }  (LEN=4)
//  Ответ-данные:  { CLASS, id, x, данные... }  (старший бит CLASS сброшен)
//
//  Полная документация протокола: docs/protocol.md
//  Карта соответствия функций с оригиналом (FUN_18xxxxxx ↔ наши): docs/map.md
//  Как DLL использует фирменная утилита CPMUtility.exe (сценарии, тесты u_*):
//  docs/utility_scenarios.md
//
//  Особенности/баги оригинала сохранены намеренно; места помечены
//  «[особенность оригинала]» или «[protocol.md §8 п.N]» — расшифровка там же.
//
//*****************************************************************************

#include <windows.h>                          // WORD/BYTE/DWORD нужны заголовку SDK
#include "I7565CPM.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#pragma comment(lib, "winmm.lib")

//=========================================================================//
// §1. ГЛОБАЛЬНОЕ СОСТОЯНИЕ                                                //
//=========================================================================//

// PORT_TABLE[256] @ 0x180012AD0, шаг 0x20:
//   +0x00 slot (8 = закрыт), +0x08 HANDLE hCom, +0x10 HANDLE hRxThread,
//   +0x18 portNo (копия номера порта — параметр RX-потока)
typedef struct {
    BYTE   slot;
    BYTE   pad0[7];
    HANDLE hCom;
    HANDLE hRxThread;
    BYTE   portNo;
    BYTE   pad1[7];
} PORT_ENTRY;

static PORT_ENTRY g_port[256];              // 0x180012AD0
static BYTE       g_nodeId[8];              // 0x180530578, 0xFF = слот свободен
static DWORD      g_funcTimeout[8];         // 0x180530580, по умолчанию 1000 мс
static WORD        g_openCount;              // 0x180530570 (в оригинале WORD)
static CRITICAL_SECTION g_cs;               // 0x180012AA8

#pragma pack(push, 1)

// Запись ожидания ответа (24 байта). Ключевое понятие DLL — с ней работают
// все отправители и приёмники. Жизненный цикл (номера § — где происходит):
//
//   свободна: flag=0, status=0xFF, buf=NULL
//        │  MarkPending: flag=1, t0=GetTickCount()                (§5)
//        ▼
//   в полёте: flag=1 ◄────── RX-поток: OnFrame / OnSdoReadSegment (§6)
//        │           │   status = p[3] кадра; при данных ещё
//        │           │     buf=malloc(len), len=N, status=0
//        │           │     ('(' — только статус; сегменты — buf или .seg-файл)
//        │           └─ CancelRequest: free(buf), len=0, status=0xFF,
//        │              t0=0, flag=0                                   (§7)
//        ▼
//   выборка результата: CheckResponse (§7), один вызов = один шаг:
//     status=0xFF: t0+timeout не истёк → CPM_Wait; истёк → сброс → CPM_Timeout
//     status='(' : → CPM_Processing (вызывающий шлёт CancelRequest, потом
//                  продолжает опрос)
//     прочий     : *pStatus=status, *pLen=len, pData ← buf;
//                  free(buf), сброс → CPM_NoError
//
// Буфер buf всегда меньше REC_BUF_MAX (0x400) байт — сегментированный приём
// больших ответов (total >= REC_BUF_MAX) идёт через временный .seg-файл.
typedef struct {
    DWORD flag;
    DWORD t0;        // GetTickCount() момента отправки
    DWORD len;       // длина принятых данных
    BYTE  status;
    BYTE  pad[3];
    BYTE *buf;       // буфер данных (malloc), < REC_BUF_MAX
} REQ_REC;           // g_pdo @0x180434570 [8][42][128], g_sdo @0x180014DB0 [8][11][2047]

// Запись событий 0x40..0x42 (12 байт) @0x180014C90
typedef struct {
    DWORD flag;
    DWORD t0;
    BYTE  status;    // +8
    BYTE  data;      // +9
    BYTE  pad[2];
} EVT_REC;
#pragma pack(pop)

static REQ_REC *g_pdo;      // [8][42][128]   @0x180434570, всего 43008 записей
static REQ_REC *g_sdo;      // [8][11][2047]  @0x180014DB0, всего 180096 записей
// [8][3] @0x180014C90 (индекс слот*3+(кл-0x40)). [особенность оригинала] он
// индексирует до slot*3+9 и выходит за 24 записи — добавлены заполнители.
static EVT_REC  g_evt[24 + 8];

// Таблица ISR: 7 групп по 8 слотов @0x180014AD0..0x180014C50, шаг группы 0x40
typedef void (*CPM_ISR)(void);
enum {
    ISR_REMOTEPDO = 0,   // 0x180014AD0
    ISR_RXPDO     = 1,   // 0x180014B10
    ISR_WRITESDO  = 2,   // 0x180014B50
    ISR_READSDO   = 3,   // 0x180014B90
    ISR_NMTERR    = 4,   // 0x180014BD0
    ISR_EMCY      = 5,   // 0x180014C10
    ISR_BOOTUP    = 6,   // 0x180014C50
    ISR_GROUP_COUNT
};
static CPM_ISR g_isr[ISR_GROUP_COUNT][8];

// ---- Кольцевые очереди событий (глобальные, по 256 записей) ----
#pragma pack(push, 1)
typedef struct { BYTE slot, node; }                            QBOOT; // 2
typedef struct { BYTE slot, b[9]; }                            QEMCY; // 10: b[0]=узел, b[1..8]=EMCY (см. GetEMCYData)
typedef struct { BYTE slot, node, mode; }                      QNMT;  // 3
typedef struct { BYTE slot, pad; WORD index; BYTE sub; }       QRSDO; // 5
typedef struct { BYTE slot, len; BYTE d[9]; }                  QWSDO; // 10
typedef struct { BYTE slot; WORD cobid; }                      QRPDO; // 3
typedef struct { BYTE slot; WORD cobid; BYTE len; BYTE d[8]; } QXPDO; // 12
#pragma pack(pop)

static QBOOT g_qBoot[256];  static BYTE g_bootTail /*0x180530572*/, g_bootHead /*...573*/;
static QEMCY g_qEmcy[256];  static BYTE g_emcyTail /*0x180530574*/, g_emcyHead /*...575*/;
static QNMT  g_qNmt[256];   static BYTE g_nmtTail  /*0x180530576*/, g_nmtHead  /*...577*/;
static QRSDO g_qRsdo[256];  static BYTE g_rsdoTail /*0x1805314A0*/, g_rsdoHead /*...A1*/;
static QWSDO g_qWsdo[256];  static BYTE g_wsdoTail /*0x1805314A2*/, g_wsdoHead /*...A3*/;
static QRPDO g_qRpdo[256];  static BYTE g_rpdoTail /*0x1805314A4*/, g_rpdoHead /*...A5*/;
static QXPDO g_qXpdo[256];  static BYTE g_xpdoTail /*0x1805314A6*/, g_xpdoHead /*...A7*/;

// Параметры EDS-конфигурации (по слоту) @0x1800121B0, шаг 0x106
typedef struct {
    char path[0x100];
    BYTE slot;
    BYTE node;
    WORD delay;
    WORD timeout;
} EDS_PARAM;
static EDS_PARAM g_edsParam[8];
static WORD   g_syncStatus[8];   // 0x1805332B0: 0x28='(': выполняется, 0=готово
static HANDLE g_syncThread[8];   // 0x1805332C0

static WORD ConfigureFromEDS(BYTE port, BYTE slot);
static DWORD WINAPI EdsThreadProc(LPVOID param);

// (определения в §7)
WORD CheckResponse(BYTE port, WORD cmd, WORD id, BYTE *pStatus, DWORD *pLen, BYTE *pData);
WORD CancelRequest(BYTE port, WORD cmd, WORD id);

//=========================================================================//
// §2. КОНСТАНТЫ ПРОТОКОЛА                                                 //
//=========================================================================//

// Байт-маркер начала кадра (':')
#define FRAME_MARK        0x3A

// Полезная нагрузка кадров служебных операций (после LEN):
#define CANCEL_TAG        0x60   // кадр отмены: {':',3|4,0x60,класс,id}
#define SEG_NEXT_TAG      0x22   // «прислать следующий сегмент»: {':',2,0x22,класс}
#define KEEPALIVE_TAG     0x40   // keep-alive: {':',1,0x40}
#define SHUTDOWN_TAG      0x03   // выключение: {':',1,0x03}

// Статус-символ прошивки «команда принята, выполняется»
#define DEV_PROCESSING    0x28   // '('
#define DEV_EMPTY         0xFF   // запись пуста

// Максимальный размер ответа, принимаемого в оперативный буфер записи
// (REQ_REC.buf). Большие ответы — через .seg-файл (см. OnSdoReadSegment).
#define REC_BUF_MAX       0x400

// Режим ожидания завершения команды — параметр BlockMode всех ожидающих API.
// Значения совпадают с оригиналом; неявно преобразуется из/в BYTE, поэтому
// экспортируемые функции передают свой BlockMode без явных приведений.
//   non-block: функция возвращается сразу — CPM_Wait (40), пока ответ не
//   принят устройством; CPM_Processing (41) — сразу после отправки.
//   block: цикл Sleep(1) внутри функции до доставки/таймаута.
struct WaitMode {
    BYTE v;
    WaitMode(BYTE b = 0) : v(b) {}
    operator BYTE() const { return v; }
};
static const WaitMode WAIT_NONBLOCK(0), WAIT_BLOCK(1);

// Классы команд (первый байт полезной нагрузки). 1..0x2A — node-ориентированные
// (записи в g_pdo, id = node-id мастера), 0x30..0x3A — COB-ID-ориентированные
// (записи в g_sdo, id = COB-ID), 0x40+ — события/ответы slave-режима.
enum CpmCmd : BYTE {
    CMD_INIT_MASTER          = 0x02,
    CMD_SHUTDOWN             = 0x03,
    CMD_GET_FIRMWARE_VER     = 0x05,
    CMD_SET_MASTER_MODE      = 0x06,
    CMD_GET_MASTER_MODE      = 0x07,
    CMD_SCAN_NODE            = 0x08,
    CMD_GET_NODE_LIST        = 0x09,
    CMD_ADD_NODE             = 0x0A,
    CMD_REMOVE_NODE          = 0x0B,
    CMD_NMT_GUARDING         = 0x0C,
    CMD_NMT_HEARTBEAT        = 0x0D,
    CMD_NMT_CHANGE_STATE     = 0x0E,
    CMD_NMT_GET_STATE        = 0x0F,
    CMD_SDO_READ             = 0x10,
    CMD_SDO_WRITE            = 0x11,
    CMD_SDO_ABORT            = 0x12,
    CMD_INSTALL_PDO          = 0x13,
    CMD_REMOVE_PDO           = 0x14,
    CMD_GET_RX_PDO_ID        = 0x15,
    CMD_GET_TX_PDO_ID        = 0x16,
    CMD_CHANGE_SYNC_ID       = 0x17,
    CMD_CHANGE_EMCY_ID       = 0x18,
    CMD_GET_SYNC_ID          = 0x19,
    CMD_GET_EMCY_ID          = 0x1A,
    CMD_READ_LAST_EMCY       = 0x1B,
    CMD_INSTALL_PDO_LIST     = 0x1C,
    CMD_REMOVE_PDO_LIST      = 0x1D,
    CMD_SET_SYNC_LIST        = 0x1E,
    CMD_SET_EMCY_LIST        = 0x1F,
    CMD_GET_CYCLIC_SYNC      = 0x20,
    CMD_SET_PDO_POLLING      = 0x23,
    CMD_GET_MULTI_PDO        = 0x24,
    CMD_GET_CAN_STATUS       = 0x27,
    CMD_REMOVE_RESET_NODE    = 0x29,
    CMD_DELAY_RESP_TIMEOUT   = 0x2A,
    CMD_PDO_WRITE            = 0x30,
    CMD_PDO_REMOTE           = 0x31,
    CMD_CHANGE_PDO_ID        = 0x32,
    CMD_DYNAMIC_PDO          = 0x33,
    CMD_PDO_USE_ENTRY        = 0x34,
    CMD_PDO_TX_TYPE          = 0x35,
    CMD_PDO_EVENT_TIMER      = 0x36,
    CMD_GET_PDO_MAP_INFO     = 0x37,
    CMD_GET_PDO_LAST_DATA    = 0x38,
    CMD_SEND_SYNC_MSG        = 0x39,
    CMD_PDO_INHIBIT_TIME     = 0x3A,
    CMD_MASTER_EVENT         = 0x40,   // событие-маска (BootUp/EMCY/...)
    CMD_RESP_MASTER_SDO      = 0x41,   // ответ slave-мастера на SDO-чтение
    CMD_RESP_MASTER_PDO      = 0x42,   // ответ slave-мастера на Remote-PDO
    CMD_MASTER_BOOTUP        = 0x49    // посылка boot-up мастера
};

// Диапазоны классов (границы веток CheckResponse / RX-диспетчера)
static inline bool IsPdoClass(WORD cmd)   { return (WORD)(cmd - 1) < 0x2A; }      // 1..0x2A
static inline bool IsSdoChannel(WORD cmd) { return (WORD)(cmd - 0x30) < 0x0B; }   // 0x30..0x3A

// Биты маски в кадре события CMD_MASTER_EVENT (байт p[3]). Каждому биту
// соответствуют очередь g_qXxx и ISR-группа; поля события идут с p[4] в
// порядке битов ниже (от 0x40 к 0x01). См. FireEvent / RxThreadProc.
// Полная спецификация с раскладкой полей: docs/protocol.md §5.3.
enum EvtMask : BYTE {
    EVTM_BOOTUP       = 0x40,   // узел поднялся {Node}                  → g_qBoot / ISR_BOOTUP
    EVTM_EMCY         = 0x20,   // аварийная ситуация {Node, 8 байт}     → g_qEmcy / ISR_EMCY
    EVTM_NMTERR       = 0x10,   // guarding/heartbeat {Node, Mode}       → g_qNmt / ISR_NMTERR
    EVTM_READSDO      = 0x08,   // SDO-чтение к мастеру {pad,idx16,sub}  → g_qRsdo / ISR_READSDO
    EVTM_WRITESDO     = 0x04,   // SDO-запись к мастеру {len, данные}    → g_qWsdo / ISR_WRITESDO
    EVTM_REMOTEPDO    = 0x02,   // Remote-PDO к мастеру {LE16 cobid}     → g_qRpdo / ISR_REMOTEPDO
    EVTM_RXPDO        = 0x01    // Rx-PDO к мастеру {LE16 cobid,len,данные} → g_qXpdo / ISR_RXPDO
};

//=========================================================================//
// §3. НИЗКИЙ УРОВЕНЬ: COM, СЛОТЫ, ПОТОКИ                                  //
//=========================================================================//

static void InitGlobals(void)   // оригинал FUN_180001010
{
    int i, s, c;

    InitializeCriticalSection(&g_cs);
    // [оригинал: _DAT_180530578 = 0xFFFFFFFFFFFFFFFF] все слоты «не инициализированы».
    // 0xFF, не 0: иначе после несостоявшего InitMaster (порт открыт, handshake
    // сорвался) CheckMaster считал бы мастер инициализированным — на реальном
    // железе это видно сразу (ScanNode/Shutdown идут в порт вместо отказа 7).
    memset(g_nodeId, 0xFF, sizeof(g_nodeId));
    memset(g_isr, 0, sizeof(g_isr));
    memset(g_evt, 0, sizeof(g_evt));
    // [оригинал 0x180001230] у свободной записи события status = 0xFF, а не 0:
    // иначе CheckResponse для 0x41/0x42 (и для чужой записи 0x40+9 у BootUp)
    // сразу видит «доставленный» статус 0 — ResponseMasterSDO/PDO не ждали
    // подтверждения, а MasterSendBootupMsg после ошибки записи возвращал 0.
    for (i = 0; i < (int)(sizeof(g_evt) / sizeof(g_evt[0])); i++)
        g_evt[i].status = DEV_EMPTY;
    for (i = 0; i < 8; i++)
        g_funcTimeout[i] = 1000;
    for (s = 0; s < 8; s++)
        for (c = 0; c < 42 * 128; c++) {
            g_pdo[s * 42 * 128 + c].flag = 0;
            g_pdo[s * 42 * 128 + c].status = DEV_EMPTY;
            g_pdo[s * 42 * 128 + c].buf = NULL;
        }
    for (s = 0; s < 8; s++)
        for (c = 0; c < 11 * 2047; c++) {
            g_sdo[s * 11 * 2047 + c].flag = 0;
            g_sdo[s * 11 * 2047 + c].status = DEV_EMPTY;
            g_sdo[s * 11 * 2047 + c].buf = NULL;
        }
    for (i = 0; i < 256; i++) {
        g_port[i].slot = 8;
        g_port[i].hCom = INVALID_HANDLE_VALUE;
        g_port[i].hRxThread = INVALID_HANDLE_VALUE;
        g_port[i].portNo = (BYTE)i;
    }
}

static WORD ComWrite(BYTE port, WORD len, const void *buf)
{
    DWORD written = 0;
    if (!WriteFile(g_port[port].hCom, buf, len, &written, NULL))
        return CPM_SendCmdErr;                    // 0x27 = 39
    if (written != len)
        return CPM_SendLose;                      // 0x26 = 38
    return 0;
}

static WORD ComRead(BYTE port, WORD *len, void *buf)
{
    DWORD n = 0;
    *len = 0;
    if (!ReadFile(g_port[port].hCom, buf, 0x200, &n, NULL) || n == 0)
        return CPM_CmdReceErr;                    // 0x0E = 14
    *len = (WORD)n;
    return 0;
}

static void CloseCom(BYTE port)                   // оригинал FUN_1800028F0
{
    CloseHandle(g_port[port].hCom);
    g_port[port].slot = 8;
    g_openCount--;
    g_port[port].hCom = 0;
}

static WORD OpenCom(BYTE port, DWORD baudRate)    // оригинал FUN_180002940
{
    char name[16];
    DCB dcb;
    COMMTIMEOUTS tmo;
    HANDLE h;

    if (port == 0)
        return CPM_ComPortErr;                    // 3
    if (g_openCount >= 8)
        return CPM_MasterFull;                    // 4

    sprintf(name, "\\\\.\\COM%d", port);
    h = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return CPM_OpenComErr;                    // 2

    tmo.ReadIntervalTimeout = MAXDWORD;
    tmo.ReadTotalTimeoutMultiplier = 0;
    tmo.ReadTotalTimeoutConstant = 0;
    tmo.WriteTotalTimeoutMultiplier = 0;
    tmo.WriteTotalTimeoutConstant = 100;
    if (!SetCommTimeouts(h, &tmo)) { CloseCom(port); return CPM_OpenComErr; }

    GetCommState(h, &dcb);
    dcb.StopBits = 0;                             // 1 стоп-бит
    dcb.ByteSize = 8;
    dcb.Parity = 0;                               // нет чётности
    dcb.fParity = 0;
    dcb.BaudRate = baudRate;                      // 0xE1000 = 921600
    if (!SetCommState(h, &dcb)) { CloseCom(port); return CPM_OpenComErr; }

    g_port[port].slot = (BYTE)g_openCount;
    g_openCount++;
    g_port[port].hCom = h;
    return 0;
}

static void KillRxThread(BYTE port)               // оригинал FUN_180001670
{
    DWORD code = 0;
    GetExitCodeThread(g_port[port].hRxThread, &code);
    TerminateThread(g_port[port].hRxThread, code);
    g_port[port].hRxThread = 0;
}

static void KillSyncThread(BYTE port)             // оригинал FUN_180002740
{
    DWORD code = 0;
    BYTE slot = g_port[port].slot;
    GetExitCodeThread(g_syncThread[slot], &code);
    TerminateThread(g_syncThread[slot], code);
    g_syncThread[slot] = 0;
    g_syncStatus[slot] = 0;
}

// Проверить, что порт инициализирован; вернуть node-id мастера.
static WORD CheckMaster(BYTE port, BYTE *pNode)
{
    BYTE slot = g_port[port].slot;
    if (slot >= 8 || g_nodeId[slot] == DEV_EMPTY) {
        if (pNode) *pNode = DEV_EMPTY;
        return CPM_MasterNotInit;                 // 7
    }
    if (pNode) *pNode = g_nodeId[slot];
    return CPM_NoError;
}

//=========================================================================//
// §4. ХЕЛПЕРЫ ПОРЯДКА БАЙТОВ И СБОРКИ КАДРОВ                              //
//=========================================================================//

static void  put_le16(BYTE *p, int off, WORD v)  { p[off] = (BYTE)v; p[off + 1] = (BYTE)(v >> 8); }
static void  put_le32(BYTE *p, int off, DWORD v) { p[off] = (BYTE)v; p[off + 1] = (BYTE)(v >> 8);
                                                   p[off + 2] = (BYTE)(v >> 16); p[off + 3] = (BYTE)(v >> 24); }
static WORD  get_le16(const BYTE *p, int off)    { return (WORD)(p[off] | (p[off + 1] << 8)); }
static DWORD get_le32(const BYTE *p, int off)    { return (DWORD)p[off] | ((DWORD)p[off + 1] << 8) |
                                                          ((DWORD)p[off + 2] << 16) | ((DWORD)p[off + 3] << 24); }

// Обёртка над полезной нагрузкой принятого кадра (p = payload, len = LEN).
// Назначение — самодокументируемый разбор: смещения полей получают имена
// в точке использования (u8(3) = маска/маркер, u16le(1) = id...), вместо
// «магических» p[off+N] по всему коду. Проверок границ, как и в оригинале,
// нет: короткий кадр читает байты за payload — то же поведение.
struct Frame {
    const BYTE *p;
    WORD len;
    BYTE        u8(WORD off) const  { return p[off]; }
    WORD        u16le(WORD off) const { return get_le16(p, off); }
    DWORD       u32le(WORD off) const { return get_le32(p, off); }
    const BYTE *field(WORD off) const { return p + off; }   // для memcpy
    DWORD       rest(WORD hdr) const  { return (DWORD)(len - hdr); } // данные после заголовка hdr (32 бита — как в оригинале)
};

// Собрать кадр {':', LEN, cmd, id[idBytes], params[nParams]}.
// idBytes: 0 — без id, 1 — node-id, 2 — COB-ID (little-endian).
// Возвращает полную длину кадра (LEN + 2).
static WORD BuildFrame(BYTE *tx, BYTE cmd, WORD id, int idBytes,
                       const BYTE *params, WORD nParams)
{
    WORD len = (WORD)(1 + idBytes + nParams);
    WORD k = 3;
    tx[0] = FRAME_MARK;
    tx[1] = (BYTE)len;
    tx[2] = cmd;
    if (idBytes >= 1) tx[k++] = (BYTE)id;
    if (idBytes >= 2) tx[k++] = (BYTE)(id >> 8);
    if (nParams) memcpy(tx + k, params, nParams);
    return (WORD)(len + 2);
}

//=========================================================================//
// §5. ЯДРО КОМАНДЫ                                                        //
//=========================================================================//

static void MarkPending(REQ_REC *result)
{
    result->flag = 1;
    result->t0 = GetTickCount();
}

// Индексация массивов записей — плоские формулы оригинала (см. REQ_REC):
//   g_pdo: 8 слотов × 42 класса (1..0x2A, id = node-id мастера) × 128 строк;
//   g_sdo: 8 слотов × 11 каналов (0x30..0x3A, id = COB-ID)    × 2047 строк.
// Границ id нет и в оригинале: id усекается до &0xFFFF, но строк меньше
// (128/2047), поэтому id сверх числа строк попадёт в запись соседнего
// класса — поведение сохранено как есть.
static REQ_REC *PdoRec(BYTE slot, WORD cmd, WORD id)
{
    return &g_pdo[((DWORD)slot * 42 + cmd) * 128 + (id & 0xFFFF)];
}

static REQ_REC *SdoRec(BYTE slot, WORD cmd, WORD id)
{
    return &g_sdo[((DWORD)slot * 11 + (cmd - 0x30)) * 2047 + (id & 0xFFFF)];
}

// Стандартный цикл ожидания ответа (семантика всех ожидающих функций).
//   result==0 и status != '(' → доставлено (данные в buf) → 0
//   Processing → CancelRequest, неудача → выход; иначе Sleep(1)
//   Wait       → Sleep(1) если block, иначе выход
//   Timeout и пр. → выход с кодом
static WORD WaitResponse(BYTE port, WORD cmd, WORD id, WaitMode block,
                         BYTE *pSt, DWORD *pLen, BYTE *buf)
{
    BYTE stScratch, bufScratch[1100];
    DWORD lenScratch;
    WORD result;

    if (!pSt)  pSt  = &stScratch;
    if (!pLen) pLen = &lenScratch;
    if (!buf)  buf  = bufScratch;

    for (;;) {
        result = CheckResponse(port, cmd, id, pSt, pLen, buf);
        if (result == CPM_NoError) {
            if (*pSt != DEV_PROCESSING)           // '(' — обработка не завершена
                return CPM_NoError;
        } else if (result == CPM_Processing) {
            // [оригинал] при неудаче отмены пробрасывается РЕЗУЛЬТАТ отмены
            // (напр. CPM_UnknowCmd для классов без кадра отмены)
            WORD c = CancelRequest(port, cmd, id);
            if (c != 0)
                return c;
            if (!block) {                           // [оригинал] non-block: Sleep(1) и 40 без повторного опроса
                Sleep(1);
                return CPM_Wait;
            }
        } else if (result == CPM_Wait) {
            if (!block)
                return result;
        } else {
            return result;
        }
        Sleep(1);
    }
}

// Пометить запись, отправить кадр, послать отмену предыдущего запроса.
// [оригинал] результаты ComWrite и CancelRequest пробрасываются как есть
// (ComWrite: 39/38; CancelRequest: 13 для классов без кадра отмены).
// ignoreWriteErr: true — ошибка записи игнорируется (ScanNode, [оригинал]).
static WORD SendMarked(BYTE port, const BYTE *frame, WORD frameLen,
                       WORD cmd, WORD recId, REQ_REC *rec, bool ignoreWriteErr)
{
    WORD result, c;
    if (rec)
        MarkPending(rec);
    result = ComWrite(port, frameLen, frame);
    if (result != 0 && !ignoreWriteErr)
        return result;
    c = CancelRequest(port, cmd, recId);
    if (c != 0)
        return c;
    return CPM_NoError;
}

// «Пустая» команда (без данных в ответе): pre-check → mark/TX/cancel → (block) ждём.
// [оригинал] non-block после успешной отправки возвращает CPM_Processing (41),
// при доставке — байт статуса устройства.
static WORD CmdVoid(BYTE port, BYTE cmd, WORD id, int idBytes,
                    const BYTE *params, WORD nParams,
                    REQ_REC *rec, WaitMode block, bool ignoreWriteErr)
{
    BYTE tx[1100], status;
    WORD n, result;

    if (rec && rec->flag == 1) {                  // запрос уже в полёте — дожидаемся
        result = WaitResponse(port, cmd, id, block, &status, NULL, NULL);
        if (result != 0)
            return result;
        return status;                                // [оригинал] байт статуса
    }
    n = BuildFrame(tx, cmd, id, idBytes, params, nParams);
    result = SendMarked(port, tx, n, cmd, id, rec, ignoreWriteErr);
    if (result != 0)
        return result;
    if (!block)
        return CPM_Processing;                    // «принято, выполняется»
    result = WaitResponse(port, cmd, id, block, &status, NULL, NULL);
    if (result != 0)
        return result;
    return status;
}

// Команда с ответом: при доставке возвращает 0 и заполняет *pSt/*pLen/data.
// [оригинал] для не-block успешной отправки: CPM_Processing (41), *pSt = 0xFF.
static WORD CmdData(BYTE port, BYTE cmd, WORD id, int idBytes,
                    const BYTE *params, WORD nParams,
                    REQ_REC *rec, WaitMode block, bool ignoreWriteErr,
                    BYTE *data, DWORD *pLen, BYTE *pSt)
{
    BYTE tx[1100];
    WORD n, result;

    *pSt = DEV_EMPTY;
    *pLen = 0;
    if (rec && rec->flag == 1)
        return WaitResponse(port, cmd, id, block, pSt, pLen, data);
    n = BuildFrame(tx, cmd, id, idBytes, params, nParams);
    result = SendMarked(port, tx, n, cmd, id, rec, ignoreWriteErr);
    if (result != 0)
        return result;
    if (block)
        return WaitResponse(port, cmd, id, block, pSt, pLen, data);
    return CPM_Processing;
}

// Дождаться подтверждения устройства на ответ slave-мастера (0x41/0x42):
// доставка -> байт статуса подтверждения; '(' -> отмена (при её неудаче —
// код отмены); таймаут -> CPM_Timeout (35). [оригинал 0x18000a9b7 / 0x18000ab55]
static WORD WaitAck(BYTE port, WORD cmd)
{
    BYTE status, data[10] = {0};
    DWORD len;
    WORD result, c;

    for (;;) {
        result = CheckResponse(port, cmd, 0, &status, &len, data);
        if (result == CPM_NoError)
            return status;
        if (result == CPM_Processing) {
            c = CancelRequest(port, cmd, 0);
            if (c != 0)
                return c;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
}

//=========================================================================//
// §6. ПРИЁМ: ДИСПЕТЧЕР КАДРОВ И RX-ПОТОК                                  //
//=========================================================================//

static void FireEvent(BYTE slot, BYTE mask, const BYTE *p)
{
    WORD off = 4;                                 // [оригинал] поля после p[3]=маска
    if (mask & EVTM_BOOTUP) {
        g_qBoot[g_bootHead].slot = slot;
        g_qBoot[g_bootHead].node = p[off];
        off += 1;
        g_bootHead++;
        if (g_bootHead == g_bootTail) g_bootTail++;
    }
    if (mask & EVTM_EMCY) {                       // 9 байт как есть (квирк геттера)
        g_qEmcy[g_emcyHead].slot = slot;
        memcpy(g_qEmcy[g_emcyHead].b, p + off, 9);
        off += 9;
        g_emcyHead++;
        if (g_emcyHead == g_emcyTail) g_emcyTail++;
    }
    if (mask & EVTM_NMTERR) {
        g_qNmt[g_nmtHead].slot = slot;
        memcpy(&g_qNmt[g_nmtHead].node, p + off, 2);
        off += 2;
        g_nmtHead++;
        if (g_nmtHead == g_nmtTail) g_nmtTail++;
    }
    if (mask & EVTM_READSDO) {
        g_qRsdo[g_rsdoHead].slot = slot;
        memcpy(&g_qRsdo[g_rsdoHead].pad, p + off, 4);
        off += 4;
        g_rsdoHead++;
        if (g_rsdoHead == g_rsdoTail) g_rsdoTail++;
    }
    if (mask & EVTM_WRITESDO) {
        g_qWsdo[g_wsdoHead].slot = slot;
        memcpy(&g_qWsdo[g_wsdoHead].len, p + off, p[off] + 1);
        off = (WORD)(off + p[off] + 1);
        g_wsdoHead++;
        if (g_wsdoHead == g_wsdoTail) g_wsdoTail++;
    }
    if (mask & EVTM_REMOTEPDO) {
        g_qRpdo[g_rpdoHead].slot = slot;
        memcpy(&g_qRpdo[g_rpdoHead].cobid, p + off, 2);
        off += 2;
        g_rpdoHead++;
        if (g_rpdoHead == g_rpdoTail) g_rpdoTail++;
    }
    if (mask & EVTM_RXPDO) {
        g_qXpdo[g_xpdoHead].slot = slot;
        memcpy(&g_qXpdo[g_xpdoHead].cobid, p + off, 2);
        g_qXpdo[g_xpdoHead].len = p[off + 2];
        memcpy(g_qXpdo[g_xpdoHead].d, p + off + 3, p[off + 2]);
        g_xpdoHead++;
        if (g_xpdoHead == g_xpdoTail) g_xpdoTail++;
    }
}

// Сегментированный SDO-чтение: класс 0x10, p[3] = 'A' (первый сегмент) или 0.
// Ответ: [10][node][x]['A'|0][idx_hi][idx_lo][sub][total32][данные...]
// Назначение/механика сегментов: docs/segments.md, формат — protocol.md §5.1.
// [особенность оригинала] временный файл "%d_%d_%02X%02X_%02X.seg" строится
// из (slot, node, il, ih, sub) — SDOReadFile ищет "%d_%d_%04X_%02X.seg"
// от (slot, node, Index, SubIndex) и, как правило, НЕ находит файл: индекс
// записан двумя полями в порядке (il, ih), т.е. байтами наоборот.
static void OnSdoReadSegment(BYTE port, BYTE slot, WORD flen, const BYTE *p, REQ_REC *result)
{
    // Заголовок сегмента: [0x10][node][x][marker][ih][il][sub][total32][данные с 0x0B]
    Frame frame = { p, flen };
    BYTE  node   = frame.u8(1);
    BYTE  marker = frame.u8(3);                      // 'A' — первый сегмент, 0 — продолжение
    WORD  ih     = frame.u8(4);                      // индекс big-endian: старший байт
    WORD  il     = frame.u8(5);                      // младший
    BYTE  sub    = frame.u8(6);
    DWORD total  = frame.u32le(7);                   // полный размер ответа
    char name[0x32];
    FILE *f;
    BYTE tx[4];

    if (marker == 'A') {                          // первый сегмент
        if (result->buf) { free(result->buf); result->buf = NULL; result->len = 0; }
        if (total < REC_BUF_MAX) {
            result->buf = (BYTE *)malloc(total + 4);
            if (!result->buf) { result->status = CPM_MemAllocErr; return; }
            memcpy(result->buf, frame.field(3), 4);       // заголовок (idx+sub)
            result->len += 4;
        } else {
            // [квирк] имя из il/ih в ПРЯМОМ порядке (не big-endian) — поэтому
            // SDOReadFile, собирающее "%04X" из Index, файл не находит
            sprintf(name, "%d_%d_%02X%02X_%02X.seg", slot, node, il, ih, sub);
            f = fopen(name, "wb+");               // modeCreate|ReadWrite|Binary
            if (!f) { result->status = CPM_MemAllocErr; return; }
            fclose(f);
            result->len = 0;
        }
    }

    if (total < REC_BUF_MAX) {
        memcpy(result->buf + result->len, frame.field(0x0B), frame.rest(0x0B));
        result->len += frame.rest(0x0B);
    } else {
        sprintf(name, "%d_%d_%02X%02X_%02X.seg", slot, node, il, ih, sub);
        f = fopen(name, "r+b");
        if (!f) { result->status = CPM_MemAllocErr; return; }
        fseek(f, 0, SEEK_END);
        fwrite(frame.field(0x0B), 1, frame.rest(0x0B), f);
        fclose(f);
        result->len += frame.rest(0x0B);
    }

    if (total < REC_BUF_MAX) {
        if (total < result->len - 4) { result->status = CPM_SegLenErr; return; }
        if (result->len - 4 == total) { result->status = 0; return; }   // приём завершён
    } else {
        if (total < result->len) { result->status = CPM_SegLenErr; return; }
        if (result->len == total)    { result->status = 0; return; }
    }

    // данных мало — запросить следующий сегмент: {':',2,0x22,node}
    tx[0] = FRAME_MARK; tx[1] = 0x02; tx[2] = SEG_NEXT_TAG;
    tx[3] = node;
    result->status = DEV_PROCESSING;                   // '(' = идёт приём
    {
        WORD w = ComWrite(port, 4, tx);                // [оригинал 0x180003286] код записи как есть (39/38)
        if (w != 0)
            result->status = (BYTE)w;
    }
}

// Обработка одного кадра данных/статуса.
//   flen — значение LEN-байта кадра
//   p    — полезная нагрузка: p[0] = класс, p[1..] = id/данные
static void OnFrame(BYTE port, WORD flen, const BYTE *p)
{
    BYTE slot = g_port[port].slot;
    BYTE cls = p[0];
    BYTE b = cls & 0x7F;
    REQ_REC *result;

    if (b == 0 || flen == 0)                      // [оригинал] класс 0 игнорируется
        return;
    Frame frame = { p, flen };

    if (cls & 0x80) {
        // ---------- кадр-статус ----------
        if (flen == 4) {
            if (b < 0x41) {                       // классы 1..0x2A (g_pdo)
                result = PdoRec(slot, b, frame.u8(1));
                if (result->flag == 1) {
                    if (frame.u8(3) != DEV_PROCESSING) { // не '(' — сбросить буфер данных
                        result->len = 0;
                        if (result->buf) { free(result->buf); result->buf = NULL; }
                    }
                    result->status = frame.u8(3);
                }
            } else {                              // классы >= 0x41 (записи событий)
                EVT_REC *evt = &g_evt[slot * 3 + (b - 0x40)];
                if (evt->flag == 1)
                    evt->status = frame.u8(3);
            }
        } else {                                  // SDO-каналы 0x30..0x3A: статус в p[4]
            result = SdoRec(slot, b, frame.u16le(1));
            if (result->flag == 1) {
                result->len = 0;
                if (result->buf) { free(result->buf); result->buf = NULL; }
                result->status = frame.u8(4);
            }
        }
        return;
    }

    // ---------- кадр данных ----------
    // SDO-канальные данные: 0x31 PDORemote, 0x37 GetPDOMapInfo, 0x38 GetPDOLastData
    if (b == CMD_PDO_REMOTE ||
        (b >= CMD_GET_PDO_MAP_INFO && b <= CMD_GET_PDO_LAST_DATA)) {
        result = SdoRec(slot, b, frame.u16le(1));
        if (result->flag == 1) {
            result->len = frame.rest(4);
            if (result->buf) free(result->buf);
            result->buf = (BYTE *)malloc(result->len);
            if (!result->buf) { result->status = CPM_MemAllocErr; return; }
            memcpy(result->buf, frame.field(4), result->len);
            result->status = 0;
        }
        return;
    }

    if (b == CMD_MASTER_EVENT) {
        // событие: p[3] = маска EvtMask, поля с p[4] в порядке битов маски
        BYTE mask = frame.u8(3);
        if (mask != 0)
            FireEvent(slot, mask, p);
        g_evt[slot * 3].data = mask;              // запись [slot][0x40]
        g_evt[slot * 3].status = 0;
        return;
    }

    // классы 1..42 (включая 0x10 SDO-чтение и 0x49 BootUp)
    result = PdoRec(slot, b, frame.u8(1));
    if (result->flag == 1) {
        if (b == CMD_SDO_READ && (frame.u8(3) == 'A' || frame.u8(3) == 0)) {
            // сегментированный SDO-чтение
            OnSdoReadSegment(port, slot, flen, p, result);
        } else {
            result->len = frame.rest(3);
            if (result->buf) free(result->buf);
            result->buf = (BYTE *)malloc(result->len);
            if (!result->buf) { result->status = CPM_MemAllocErr; return; }
            memcpy(result->buf, frame.field(3), result->len);
            result->status = 0;
        }
    }
}

// --- RX-поток (оригинал FUN_1800035A0, создаётся FUN_180003940) ---

static void FireIsr(BYTE slot, int group, BYTE head, BYTE tail)
{
    if (head != tail && g_isr[group][slot] != NULL)
        g_isr[group][slot]();
}

static void SendKeepAlive(BYTE port)              // оригинал FUN_1800034F0
{
    BYTE slot = g_port[port].slot;
    BYTE ka[3];
    if (slot < 8 && g_nodeId[slot] != DEV_EMPTY) {
        ka[0] = FRAME_MARK; ka[1] = 0x01; ka[2] = KEEPALIVE_TAG;
        ComWrite(port, 3, ka);
    }
}

static DWORD WINAPI RxThreadProc(LPVOID param)
{
    BYTE port = *(BYTE *)param;                   // param = &g_port[port].portNo
    BYTE slot = g_port[port].slot;
    BYTE acc[512], rbuf[512];
    WORD accLen = 0;                              // длина накопителя (':' + LEN + часть)
    int  state = 0;                               // 0:скан, 1:есть ':', 2:частичный кадр
    WORD i, n;
    int  rdFail = 0, tick5 = 0;

    for (;;) {
        if (ComRead(port, &n, rbuf) == 0) {
            i = 0;
            while (i < n) {
                if (state == 0) {
                    if (rbuf[i] != FRAME_MARK) { i++; continue; }
                    if (i == n - 1) {             // ':' — последний байт в буфере
                        acc[0] = FRAME_MARK; accLen = 1; state = 1;
                        break;
                    } else {
                        BYTE lenb = rbuf[i + 1];
                        if ((WORD)(n - i - 2) < lenb) {
                            accLen = n - i;
                            memcpy(acc, rbuf + i, accLen);
                            state = 2;
                            break;
                        }
                        OnFrame(port, lenb, rbuf + i + 2);
                        i = (WORD)(i + lenb + 2);
                    }
                }
                else if (state == 1) {
                    if ((WORD)(n - 1) < rbuf[0]) {
                        memcpy(acc + 1, rbuf, n);
                        accLen = n + 1; state = 2;
                        break;
                    }
                    memcpy(acc + 1, rbuf, rbuf[0] + 1);
                    OnFrame(port, rbuf[0], acc + 2);
                    i = (WORD)(i + rbuf[0] + 1);
                    state = 0; accLen = 0;
                }
                else { // state == 2
                    WORD need = (WORD)(acc[1] - accLen + 2);
                    if (need <= (WORD)(n - i)) {
                        memcpy(acc + accLen, rbuf + i, need);
                        OnFrame(port, (WORD)(accLen + need - 2), acc + 2);
                        i = (WORD)(i + need);
                        state = 0; accLen = 0;
                    } else {
                        memcpy(acc + accLen, rbuf + i, n - i);
                        accLen += n - i;
                        break;
                    }
                }
            }
        } else {
            if (++rdFail == 10) { state = 0; accLen = 0; rdFail = 0; }
        }

        if (tick5 == 0) {
            // диспетчеризация ISR по непустым очередям (порядок оригинала)
            FireIsr(slot, ISR_BOOTUP,    g_bootHead, g_bootTail);
            FireIsr(slot, ISR_EMCY,      g_emcyHead, g_emcyTail);
            FireIsr(slot, ISR_NMTERR,    g_nmtHead,  g_nmtTail);
            FireIsr(slot, ISR_READSDO,   g_rsdoHead, g_rsdoTail);
            FireIsr(slot, ISR_WRITESDO,  g_wsdoHead, g_wsdoTail);
            FireIsr(slot, ISR_REMOTEPDO, g_rpdoHead, g_rpdoTail);
            FireIsr(slot, ISR_RXPDO,     g_xpdoHead, g_xpdoTail);
            SendKeepAlive(port);
        }
        if (++tick5 == 5) tick5 = 0;

        Sleep(1);
    }
}

static void StartRxThread(BYTE port)              // оригинал FUN_180003940
{
    g_port[port].hRxThread =
        CreateThread(NULL, 0, RxThreadProc, &g_port[port].portNo, 0, NULL);
}

//=========================================================================//
// §7. CHECKRESPONSE / CANCELREQUEST                                       //
//=========================================================================//

WORD CheckResponse(BYTE port, WORD cmd, WORD id,
                   BYTE *pStatus, DWORD *pLen, BYTE *pData)
{
    BYTE slot = g_port[port].slot;
    REQ_REC *result;
    EVT_REC *evt;
    BYTE status;
    DWORD t;

    if (IsPdoClass(cmd)) {                        // классы 1..0x2A
        result = PdoRec(slot, cmd, id);
        status = result->status;
        if (status == DEV_EMPTY) {
            if (GetTickCount() <= result->t0 + g_funcTimeout[slot])
                return CPM_Wait;
        } else if (status == DEV_PROCESSING) {        // '(': устройство обрабатывает
            t = GetTickCount();
            result->status = DEV_EMPTY;
            if (t <= result->t0 + g_funcTimeout[slot])
                return CPM_Processing;
            t = GetTickCount();
            if ((DWORD)(g_funcTimeout[slot] - t) <= g_funcTimeout[slot])
                return CPM_Processing;            // [особенность оригинала]
        } else {
            *pStatus = status;
            *pLen = result->len;
            if (result->len != 0 && result->len < REC_BUF_MAX)
                memcpy(pData, result->buf, result->len);
            if (result->buf) { free(result->buf); result->buf = NULL; }
            result->len = 0; result->status = DEV_EMPTY; result->t0 = 0; result->flag = 0;
            return CPM_NoError;
        }
        if (result->buf) { free(result->buf); result->buf = NULL; }
        result->len = 0; result->status = DEV_EMPTY; result->t0 = 0; result->flag = 0;
        return CPM_Timeout;
    }

    if (IsSdoChannel(cmd)) {                      // SDO-каналы 0x30..0x3A
        result = SdoRec(slot, cmd, id);
        status = result->status;
        if (status == DEV_EMPTY) {
            if (GetTickCount() <= result->t0 + g_funcTimeout[slot])
                return CPM_Wait;
            result->status = DEV_EMPTY;
            result->len = 0;
        } else if (status == DEV_PROCESSING) {
            t = GetTickCount();
            result->status = DEV_EMPTY;
            if (t <= result->t0 + g_funcTimeout[slot])
                return CPM_Processing;
            result->len = 0;
        } else {
            *pStatus = status;
            *pLen = result->len;
            if (result->len != 0 && result->len < REC_BUF_MAX)
                memcpy(pData, result->buf, result->len);
            free(result->buf);
            result->buf = NULL;
            result->len = 0; result->status = DEV_EMPTY; result->t0 = 0; result->flag = 0;
            return CPM_NoError;
        }
        result->t0 = 0; result->flag = 0;
        return CPM_Timeout;
    }

    if (cmd >= 0x40) {                            // события 0x40..0x42
        evt = &g_evt[slot * 3 + (cmd - 0x40)];
        status = evt->status;
        if (status == DEV_EMPTY) {
            if (GetTickCount() <= evt->t0 + g_funcTimeout[slot])
                return CPM_Wait;
            evt->status = DEV_EMPTY;
        } else if (status == DEV_PROCESSING) {
            t = GetTickCount();
            evt->status = DEV_EMPTY;
            if (t <= evt->t0 + g_funcTimeout[slot])
                return CPM_Processing;
            evt->data = 0;
        } else {
            *pStatus = status;
            *pLen = 1;
            pData[0] = evt->data;
            evt->t0 = 0; evt->flag = 0; evt->data = 0; evt->status = DEV_EMPTY;
            return CPM_NoError;
        }
        evt->data = 0; evt->t0 = 0; evt->flag = 0;
        return CPM_Timeout;
    }

    return CPM_Timeout;
}

// Отмена незавершённого запроса (оригинал FUN_1800033E0).
// Кадры: классы 1..0x2A и 0x40..0x48 — {':',3,CANCEL_TAG,cmd,id_lo};
// 0x30..0x39 — {':',4,CANCEL_TAG,cmd,id16}. Для классов БЕЗ кадра отмены
// (0x2B..0x2F, 0x3A, 0x3B..0x3F, 0x49+) кадр не шлётся, запись всё равно
// сбрасывается по формуле g_pdo (особенность оригинала), а функция
// возвращает CPM_UnknowCmd (13) — вызывающие пробрасывают этот код.
WORD CancelRequest(BYTE port, WORD cmd, WORD id)
{
    BYTE slot = g_port[port].slot;
    BYTE tx[6];
    WORD result = CPM_UnknowCmd;
    REQ_REC *rec;

    tx[0] = FRAME_MARK;
    tx[2] = CANCEL_TAG;
    tx[3] = (BYTE)cmd;

    if (IsPdoClass(cmd) || (WORD)(cmd - 0x40) < 9) {
        tx[1] = 3;
        tx[4] = (BYTE)id;
        result = ComWrite(port, 5, tx);
        if (result == 0)
            return CPM_NoError;
    } else if ((WORD)(cmd - 0x30) < 10) {
        tx[1] = 4;
        tx[4] = (BYTE)id;
        tx[5] = (BYTE)(id >> 8);
        result = ComWrite(port, 6, tx);
        if (result == 0)
            return CPM_NoError;
    }

    rec = PdoRec(slot, cmd, id);                  // формула g_pdo для любых классов
    if (rec->buf) { free(rec->buf); rec->buf = NULL; }
    rec->len = 0; rec->status = DEV_EMPTY; rec->t0 = 0; rec->flag = 0;
    return result;                                     // 13 или результат ComWrite
}

//=========================================================================//
// §8. ЭКСПОРТИРУЕМЫЕ ФУНКЦИИ                                              //
//=========================================================================//

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetVersion
// Возвращает версию DLL: 0xCC = 204 => 2.04 (FileVersion 2.0.4.0)
//*****************************************************************************
WORD CALLBACK I7565CPM_GetVersion(void)
{
    return 0xCC;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_SetFunctionTimeout
//*****************************************************************************
void CALLBACK I7565CPM_SetFunctionTimeout(BYTE ComPort, DWORD FunTimeout)
{
    BYTE slot = g_port[ComPort].slot;
    if (slot < 8 && g_nodeId[slot] != DEV_EMPTY)
        g_funcTimeout[slot] = FunTimeout;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InitMaster
// Команда {':',3,0x02,Node,BaudRate}; COM всегда открывается на 921600 бод,
// выбор скорости (0..7 => 10k..1000k) передаётся устройству.
// Non-block после отправки -> CPM_Processing (41): слот остаётся не
// инициализированным, пока следующий (block) вызов не дождётся ответа.
// Неудача рукопожатия -> CPM_ComPortErr (3).
//*****************************************************************************
WORD CALLBACK I7565CPM_InitMaster(BYTE ComPort, BYTE Node, BYTE BaudRate, BYTE BlockMode)
{
    BYTE slot = g_port[ComPort].slot;
    BYTE tx[8], status;
    DWORD rlen;
    BYTE rdata[1100];
    WORD result;
    REQ_REC *rec;

    if (slot < 8) {
        if (g_nodeId[slot] != DEV_EMPTY)
            return CPM_NoError;                    // уже инициализирован — сразу 0 (0x18000bc62)
        // порт открыт, но мастер ещё не инициализирован (предыдущий вызов был
        // non-block либо не дождался ответа): дождаться висящего запроса, ничего
        // не посылая и не трогая RX-поток (0x18000bc7a..0x18000bd14)
        rec = PdoRec(slot, CMD_INIT_MASTER, Node);
        if (rec->flag == 1) {
            for (;;) {
                result = CheckResponse(ComPort, CMD_INIT_MASTER, Node, &status, &rlen, rdata);
                if (result == CPM_NoError) {
                    if (status == 0)
                        g_nodeId[slot] = Node;
                    return status;
                }
                if (result == CPM_Processing) {
                    WORD c = CancelRequest(ComPort, CMD_INIT_MASTER, Node);
                    if (c != 0)
                        return c;                 // результат отмены как есть
                } else if (result != CPM_Wait) {
                    return result;
                }
                Sleep(1);
                if (!BlockMode)
                    return CPM_Wait;              // 40
            }
        }
    } else {
        result = OpenCom(ComPort, 0xE1000);            // 921600
        if (result != 0)
            return result;
        slot = g_port[ComPort].slot;
    }

    if (g_port[ComPort].hRxThread != 0)
        KillRxThread(ComPort);

    // ASCII-рукопожатие: "$00M\0" -> ответ должен начинаться с "!007565CPM"
    {
        BYTE req[5] = { '$', '0', '0', 'M', 0x00 };
        BYTE rb[512];
        WORD rn;
        WORD tryN;
        if (ComWrite(ComPort, 5, req) != 0)
            return CPM_ComPortErr;
        Sleep(10);
        for (tryN = 0; tryN < 10; tryN++) {
            if (ComRead(ComPort, &rn, rb) == 0 &&
                rb[0] == '!' && rb[1] == '0' && rb[2] == '0' && rb[3] == '7' &&
                rb[4] == '5' && rb[5] == '6' && rb[6] == '5' &&
                rb[7] == 'C' && rb[8] == 'P' && rb[9] == 'M')
                break;
            Sleep(5);
        }
        if (tryN == 10)
            return CPM_ComPortErr;                // [оригинал 0x18000bd61] любая неудача рукопожатия -> 3
    }

    // команда инициализации
    tx[0] = FRAME_MARK;
    tx[1] = 3;
    tx[2] = CMD_INIT_MASTER;
    tx[3] = Node;
    tx[4] = BaudRate;
    MarkPending(PdoRec(slot, CMD_INIT_MASTER, Node));
    result = ComWrite(ComPort, 5, tx);
    if (result != 0)
        return result;

    StartRxThread(ComPort);
    result = CancelRequest(ComPort, CMD_INIT_MASTER, Node);
    if (result != 0)
        return result;

    if (!BlockMode)
        return CPM_Processing;                    // 41 (0x18000be9c)

    for (;;) {
        result = CheckResponse(ComPort, CMD_INIT_MASTER, Node, &status, &rlen, rdata);
        if (result == CPM_NoError) {
            if (status == 0) break;
            if (status != DEV_PROCESSING) return status;
        } else if (result == CPM_Processing) {
            WORD c = CancelRequest(ComPort, CMD_INIT_MASTER, Node);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
    g_nodeId[slot] = Node;
    return status;                                // 0 (0x18000be97)
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ShutdownMaster
// Команда {':',1,0x03}; при успехе полностью освобождает слот.
//*****************************************************************************
WORD CALLBACK I7565CPM_ShutdownMaster(BYTE ComPort)
{
    BYTE slot = g_port[ComPort].slot;
    BYTE tx[3];
    int s, c;
    WORD w;
    REQ_REC *result;

    if (CheckMaster(ComPort, NULL) != 0)
        return CPM_MasterNotInit;

    tx[0] = FRAME_MARK; tx[1] = 0x01; tx[2] = SHUTDOWN_TAG;
    w = ComWrite(ComPort, 3, tx);
    if (w != 0)
        return w;                                // [оригинал 0x180003bb0] 39 либо 38

    KillRxThread(ComPort);
    g_nodeId[slot] = DEV_EMPTY;

    // очистить все записи ожидания слота
    for (c = 0; c < 42 * 128; c++) {
        result = &g_pdo[slot * 42 * 128 + c];
        result->flag = 0; result->status = DEV_EMPTY; result->len = 0;
        if (result->buf) { free(result->buf); result->buf = NULL; }
    }
    for (c = 0; c < 11 * 2047; c++) {
        result = &g_sdo[slot * 11 * 2047 + c];
        result->flag = 0; result->status = DEV_EMPTY; result->len = 0;
        if (result->buf) { free(result->buf); result->buf = NULL; }
    }
    for (s = 0; s < 3; s++) {
        g_evt[slot * 3 + s].flag = 0;
        g_evt[slot * 3 + s].status = DEV_EMPTY;
        g_evt[slot * 3 + s].data = 0;
    }
    // [protocol.md §8 п.3] очереди общие — сбрасываются целиком, кроме счётчиков BootUp
    g_emcyTail = g_emcyHead = 0;
    g_nmtTail = g_nmtHead = 0;
    g_rsdoTail = g_rsdoHead = 0;
    g_wsdoTail = g_wsdoHead = 0;
    g_rpdoTail = g_rpdoHead = 0;
    g_xpdoTail = g_xpdoHead = 0;

    CloseCom(ComPort);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_MasterSendBootupMsg
// [особенность оригинала] CheckResponse для класса 0x49 ищет ответ в чужой
// записи событий g_evt[slot*3+9] (0x180001592): у неё t0 = 0, поэтому после
// ошибки записи (запись ожидания остаётся помеченной) следующий вызов сразу
// возвращает CPM_Timeout (35), не ожидая таймаута.
//*****************************************************************************
WORD CALLBACK I7565CPM_MasterSendBootupMsg(BYTE ComPort, BYTE BlockMode)
{
    BYTE node;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    return CmdVoid(ComPort, CMD_MASTER_BOOTUP, node, 0, NULL, 0,
                   PdoRec(g_port[ComPort].slot, CMD_MASTER_BOOTUP, node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetCANStatus
// Единственная функция, помечающая запись без предпроверки (перезапускает
// запрос); TX id = 0, но запись адресуется node-id мастера.
//*****************************************************************************
WORD CALLBACK I7565CPM_GetCANStatus(BYTE ComPort, BYTE *bStatus)
{
    BYTE node, status;
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;

    {
        BYTE tx[4];
        WORD c;
        tx[0] = FRAME_MARK; tx[1] = 2;
        tx[2] = CMD_GET_CAN_STATUS; tx[3] = 0;
        MarkPending(PdoRec(g_port[ComPort].slot, CMD_GET_CAN_STATUS, node));
        result = ComWrite(ComPort, 4, tx);
        if (result != 0)
            return result;
        c = CancelRequest(ComPort, CMD_GET_CAN_STATUS, node);
        if (c != 0)
            return c;
    }

    for (;;) {
        result = CheckResponse(ComPort, CMD_GET_CAN_STATUS, node, &status, &rlen, bStatus);
        if (result == CPM_NoError) {
            if (status != DEV_PROCESSING)
                return status;                     // [оригинал 0x180003b0f] байт статуса устройства
        } else if (result == CPM_Processing) {
            WORD c = CancelRequest(ComPort, CMD_GET_CAN_STATUS, node);
            if (c != 0)
                return c;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetMasterMode
//*****************************************************************************
WORD CALLBACK I7565CPM_SetMasterMode(BYTE ComPort, BYTE Mode, BYTE BlockMode)
{
    BYTE node;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    // TX без байта узла: {':',2,0x06,Mode} (запись ожидания — по node)
    return CmdVoid(ComPort, CMD_SET_MASTER_MODE, node, 0, &Mode, 1,
                   PdoRec(g_port[ComPort].slot, CMD_SET_MASTER_MODE, node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetMasterMode
// *Mode <- data[0] при статусе 0
//*****************************************************************************
WORD CALLBACK I7565CPM_GetMasterMode(BYTE ComPort, BYTE *Mode, BYTE BlockMode)
{
    BYTE node, status, rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    // TX без байта узла: {':',1,0x07}
    result = CmdData(ComPort, CMD_GET_MASTER_MODE, node, 0, NULL, 0,
                PdoRec(g_port[ComPort].slot, CMD_GET_MASTER_MODE, node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Mode = rdata[0];
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetFirmwareVersion
// *Fir_Ver <- LE16(data[0..1]) при статусе 0
//*****************************************************************************
WORD CALLBACK I7565CPM_GetFirmwareVersion(BYTE ComPort, WORD *Fir_Ver, BYTE BlockMode)
{
    BYTE node, status, rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    // TX без байта узла: {':',1,0x05}
    result = CmdData(ComPort, CMD_GET_FIRMWARE_VER, node, 0, NULL, 0,
                PdoRec(g_port[ComPort].slot, CMD_GET_FIRMWARE_VER, node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Fir_Ver = get_le16(rdata, 0);
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_EDS_Load — см. §10
//*****************************************************************************

// очистка всех записей узла Node в таблице g_pdo (после Remove*)
static void ClearNodeRecords(BYTE slot, BYTE node)
{
    int c;
    REQ_REC *result;
    for (c = 0; c < 42; c++) {
        result = PdoRec(slot, (WORD)(c + 1), node);
        result->flag = 0; result->status = DEV_EMPTY; result->len = 0;
        if (result->buf) { free(result->buf); result->buf = NULL; }
    }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_AddNode
// [семантика оригинала, из asm 0x4650] pre-check (flag==1): доставка ->
// возвращается БАЙТ СТАТУСА; Processing -> отмена, при успехе -> CPM_Wait(40);
// Wait+non-block -> 40. Отправка: ComWrite/отмена пробрасываются;
// non-block -> CPM_Processing (41); block-цикл: доставка со статусом '('
// продолжает ожидание, иначе возвращается статус.
//*****************************************************************************
WORD CALLBACK I7565CPM_AddNode(BYTE ComPort, BYTE Node, BYTE AddMode,
                               WORD DelayTime, WORD ResTimeout, BYTE BlockMode)
{
    BYTE slot, node, status, params[5], rdata[1100];
    DWORD rlen;
    WORD result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    slot = g_port[ComPort].slot;
    rec = PdoRec(slot, CMD_ADD_NODE, Node);

    if (rec->flag == 1) {
        for (;;) {
            result = CheckResponse(ComPort, CMD_ADD_NODE, Node, &status, &rlen, rdata);
            if (result == CPM_NoError)
                return status;                        // доставка -> байт статуса
            if (result == CPM_Processing) {
                c = CancelRequest(ComPort, CMD_ADD_NODE, Node);
                if (c != 0)
                    return c;
                return CPM_Wait;                  // отмена успешна -> 40
            }
            if (result != CPM_Wait)
                return result;
            if (!BlockMode)
                return CPM_Wait;
            Sleep(1);
        }
    }

    params[0] = AddMode;
    put_le16(params, 1, DelayTime);
    put_le16(params, 3, ResTimeout);
    {
        BYTE tx[16];
        WORD n;
        n = BuildFrame(tx, CMD_ADD_NODE, Node, 1, params, 5);
        MarkPending(rec);
        result = ComWrite(ComPort, n, tx);
        if (result != 0)
            return result;
        c = CancelRequest(ComPort, CMD_ADD_NODE, Node);
        if (c != 0)
            return c;
        if (!BlockMode)
            return CPM_Processing;                // 41
    }
    for (;;) {
        result = CheckResponse(ComPort, CMD_ADD_NODE, Node, &status, &rlen, rdata);
        if (result == CPM_NoError) {
            if (status != DEV_PROCESSING)
                return status;
        } else if (result == CPM_Processing) {
            c = CancelRequest(ComPort, CMD_ADD_NODE, Node);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        } else if (result != CPM_Wait) {
            return result;
        }
        Sleep(1);
    }
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemoveNode
// При успешном ответе очищает все записи узла в g_pdo.
//*****************************************************************************
static WORD RemoveNodeImpl(BYTE ComPort, BYTE Node, BYTE BlockMode, BYTE cmd)
{
    BYTE node, status, data[1100];
    DWORD len;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, cmd, Node, 1, NULL, 0,
                PdoRec(g_port[ComPort].slot, cmd, Node),
                BlockMode, false, data, &len, &status);
    if (result == 0) {                           // доставка: очистить записи узла и
        ClearNodeRecords(g_port[ComPort].slot, Node);
        return status;                           // вернуть байт статуса (0x180004a17 / 0x180004b37)
    }
    return result;
}

WORD CALLBACK I7565CPM_RemoveNode(BYTE ComPort, BYTE Node, BYTE BlockMode)
{
    return RemoveNodeImpl(ComPort, Node, BlockMode, CMD_REMOVE_NODE);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemoveAndResetNode
//*****************************************************************************
WORD CALLBACK I7565CPM_RemoveAndResetNode(BYTE ComPort, BYTE Node, BYTE BlockMode)
{
    return RemoveNodeImpl(ComPort, Node, BlockMode, CMD_REMOVE_RESET_NODE);
}

//*****************************************************************************
// Driver Version: 2.03  Function: I7565CPM_DelayAndResponseTimeout
//*****************************************************************************
WORD CALLBACK I7565CPM_DelayAndResponseTimeout(BYTE ComPort, BYTE Node,
                                               WORD DelayTime, WORD ResTimeout,
                                               BYTE BlockMode)
{
    BYTE node, params[4];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, DelayTime);
    put_le16(params, 2, ResTimeout);
    return CmdVoid(ComPort, CMD_DELAY_RESP_TIMEOUT, Node, 1, params, 4,
                   PdoRec(g_port[ComPort].slot, CMD_DELAY_RESP_TIMEOUT, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ScanNode (id записи = 0)
// *NodeList: 16 байт, бит i = узел i+1 присутствует. [оригинал] результат
// ComWrite игнорируется; non-block -> CPM_Processing (41); доставка ->
// байт статуса.
//*****************************************************************************
WORD CALLBACK I7565CPM_ScanNode(BYTE ComPort, BYTE S_Node, BYTE E_Node,
                                BYTE *NodeList, BYTE BlockMode)
{
    BYTE node, tx[8], status;
    WORD n, result;
    REQ_REC *rec;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    rec = PdoRec(g_port[ComPort].slot, CMD_SCAN_NODE, 0);

    if (rec->flag == 1) {                         // запрос уже в полёте
        result = WaitResponse(ComPort, CMD_SCAN_NODE, 0, BlockMode, &status, NULL, NodeList);
        if (result != 0)
            return result;
        return status;
    }

    {
        BYTE params[2];
        params[0] = S_Node;
        params[1] = E_Node;
        n = BuildFrame(tx, CMD_SCAN_NODE, 0, 0, params, 2);
    }
    result = SendMarked(ComPort, tx, n, CMD_SCAN_NODE, 0, rec, true);
    if (result != 0)
        return result;
    if (!BlockMode)
        return CPM_Processing;                    // [оригинал] 41
    result = WaitResponse(ComPort, CMD_SCAN_NODE, 0, BlockMode, &status, NULL, NodeList);
    if (result != 0)
        return result;
    return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetNodeList (id записи = 0)
//*****************************************************************************
WORD CALLBACK I7565CPM_GetNodeList(BYTE ComPort, BYTE *NodeList, BYTE BlockMode)
{
    BYTE node, tx[8], status;
    WORD n, result;
    REQ_REC *rec;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    rec = PdoRec(g_port[ComPort].slot, CMD_GET_NODE_LIST, 0);

    if (rec->flag == 1) {
        result = WaitResponse(ComPort, CMD_GET_NODE_LIST, 0, BlockMode, &status, NULL, NodeList);
        if (result != 0)
            return result;
        return status;
    }

    n = BuildFrame(tx, CMD_GET_NODE_LIST, 0, 0, NULL, 0);
    result = SendMarked(ComPort, tx, n, CMD_GET_NODE_LIST, 0, rec, false);
    if (result != 0)
        return result;
    if (!BlockMode)
        return CPM_Processing;
    result = WaitResponse(ComPort, CMD_GET_NODE_LIST, 0, BlockMode, &status, NULL, NodeList);
    if (result != 0)
        return result;
    return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTChangeState
//*****************************************************************************
WORD CALLBACK I7565CPM_NMTChangeState(BYTE ComPort, BYTE Node, BYTE State, BYTE BlockMode)
{
    BYTE node, params[1];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    params[0] = State;
    return CmdVoid(ComPort, CMD_NMT_CHANGE_STATE, Node, 1, params, 1,
                   PdoRec(g_port[ComPort].slot, CMD_NMT_CHANGE_STATE, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTGetState — *State <- data[0]
//*****************************************************************************
WORD CALLBACK I7565CPM_NMTGetState(BYTE ComPort, BYTE Node, BYTE *State, BYTE BlockMode)
{
    BYTE node, status, rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, CMD_NMT_GET_STATE, Node, 1, NULL, 0,
                PdoRec(g_port[ComPort].slot, CMD_NMT_GET_STATE, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *State = rdata[0];
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTGuarding
//*****************************************************************************
WORD CALLBACK I7565CPM_NMTGuarding(BYTE ComPort, BYTE Node, WORD GuardTime,
                                   BYTE LiftTime, BYTE BlockMode)
{
    BYTE node, params[3];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, GuardTime);
    params[2] = LiftTime;
    return CmdVoid(ComPort, CMD_NMT_GUARDING, Node, 1, params, 3,
                   PdoRec(g_port[ComPort].slot, CMD_NMT_GUARDING, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_NMTHeartbeat
//*****************************************************************************
WORD CALLBACK I7565CPM_NMTHeartbeat(BYTE ComPort, BYTE Node, WORD ProduceTime,
                                    WORD ConsumeTime, BYTE BlockMode)
{
    BYTE node, params[4];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, ProduceTime);
    put_le16(params, 2, ConsumeTime);
    return CmdVoid(ComPort, CMD_NMT_HEARTBEAT, Node, 1, params, 4,
                   PdoRec(g_port[ComPort].slot, CMD_NMT_HEARTBEAT, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOReadData
// Ответ: [10][node][x][flag][idx_hi][idx_lo][sub][данные]; flag 0x80 = SDO
// abort (тогда *RDLen = 4, *RData = код abort, возврат CPM_Abort (25)).
// Доставка со статусом != 0 возвращает этот статус. Ответы >1024 байт
// принимаются сегментами (см. OnSdoReadSegment) и читаются через
// I7565CPM_SDOReadFile.
//*****************************************************************************
WORD CALLBACK I7565CPM_SDOReadData(BYTE ComPort, BYTE Node, WORD Index, BYTE SubIndex,
                                   DWORD *RDLen, BYTE *RData, BYTE BlockMode)
{
    BYTE node, status, params[3], rdata[1100] = {0};   // [оригинал] буфер обнулён
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Index);                       // little-endian в команде!
    params[2] = SubIndex;
    result = CmdData(ComPort, CMD_SDO_READ, Node, 1, params, 3,
                PdoRec(g_port[ComPort].slot, CMD_SDO_READ, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0) {
        if (rdata[0] == 0x80) {                    // SDO abort
            *RDLen = 4;
            memcpy(RData, rdata + 4, 4);
            return CPM_Abort;                     // [оригинал] 25
        } else {
            *RDLen = rlen;
            if (rlen < REC_BUF_MAX) {
                *RDLen = rlen - 4;
                memcpy(RData, rdata + 4, rlen - 4);
            }
        }
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOWriteData
// Запрос: {':',TDLen+7,0x11,Node,LE16(Index),Sub,LE16(TDLen),данные}.
// [оригинал] pre-check (flag==1): доставка -> статус; '(' -> отмена (при её
// неудаче — её код), non-block -> CPM_Wait (40); Wait+non-block -> 40.
// Запись помечается ДО отправки; ComWrite и отмена пробрасываются; non-block
// после отправки -> CPM_Processing (41); разбор при доставке со статусом 0,
// SDO abort -> CPM_Abort (25).
//*****************************************************************************
WORD CALLBACK I7565CPM_SDOWriteData(BYTE ComPort, BYTE Node, WORD Index, BYTE SubIndex,
                                    DWORD TDLen, BYTE *TData,
                                    WORD *RDLen, BYTE *RData, BYTE BlockMode)
{
    BYTE node, status, rdata[1100] = {0};        // [оригинал] буфер обнулён (там BYTE rdata[20] = {0})
    DWORD rlen;
    WORD result, c;
    REQ_REC *rec;
    BYTE *tx;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    rec = PdoRec(g_port[ComPort].slot, CMD_SDO_WRITE, Node);

    if (rec->flag == 1) {                        // запрос в полёте (0x18000609d)
        for (;;) {
            result = CheckResponse(ComPort, CMD_SDO_WRITE, Node, &status, &rlen, rdata);
            if (result == CPM_NoError)
                goto parse;
            if (result == CPM_Processing) {
                c = CancelRequest(ComPort, CMD_SDO_WRITE, Node);
                if (c != 0)
                    return c;
            } else if (result != CPM_Wait) {
                return result;
            }
            Sleep(1);
            if (!BlockMode)
                return CPM_Wait;                 // 40
        }
    }

    tx = (BYTE *)malloc(TDLen + 9);
    if (!tx)
        return CPM_MemAllocErr;
    tx[0] = FRAME_MARK;
    tx[1] = (BYTE)(TDLen + 7);
    tx[2] = CMD_SDO_WRITE;
    tx[3] = Node;
    put_le16(tx, 4, Index);
    tx[6] = SubIndex;
    put_le16(tx, 7, (WORD)TDLen);
    memcpy(tx + 9, TData, TDLen);

    MarkPending(rec);
    result = ComWrite(ComPort, (WORD)(TDLen + 9), tx);
    free(tx);
    if (result != 0)
        return result;
    c = CancelRequest(ComPort, CMD_SDO_WRITE, Node);
    if (c != 0)
        return c;

    if (!BlockMode)
        return CPM_Processing;                    // 41 (0x1800062e1)
    for (;;) {
        result = CheckResponse(ComPort, CMD_SDO_WRITE, Node, &status, &rlen, rdata);
        if (result == CPM_NoError)
            break;
        if (result == CPM_Processing) {
            c = CancelRequest(ComPort, CMD_SDO_WRITE, Node);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        }
        if (result != CPM_Wait)
            return result;
        Sleep(1);
    }
parse:
    if (status != 0)
        return status;                            // [оригинал] статус устройства
    if (rdata[0] & 0x80) {                        // SDO abort -> CPM_Abort (0x1800062ac)
        *RDLen = 4;
        memcpy(RData, rdata + 4, 4);
        return CPM_Abort;
    }
    *RDLen = (WORD)(rlen - 4);
    memcpy(RData, rdata + 4, rlen - 4);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOAbortTransmit
//*****************************************************************************
WORD CALLBACK I7565CPM_SDOAbortTransmit(BYTE ComPort, BYTE Node, WORD Index,
                                        BYTE SubIndex, DWORD TData, BYTE BlockMode)
{
    BYTE node, params[7];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Index);
    params[2] = SubIndex;
    put_le32(params, 3, TData);
    return CmdVoid(ComPort, CMD_SDO_ABORT, Node, 1, params, 7,
                   PdoRec(g_port[ComPort].slot, CMD_SDO_ABORT, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOWrite
// Запрос: {':',DLen+6,0x30,LE16(Cobid),Offset,DLen,данные,0}
//*****************************************************************************
WORD CALLBACK I7565CPM_PDOWrite(BYTE ComPort, WORD Cobid, BYTE Offset, BYTE DLen,
                                BYTE *Data, BYTE BlockMode)
{
    BYTE node, params[260];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    params[0] = Offset;
    params[1] = DLen;
    memcpy(params + 2, Data, DLen);
    params[2 + DLen] = 0;                             // завершающий байт 0
    return CmdVoid(ComPort, CMD_PDO_WRITE, Cobid, 2, params, (WORD)(DLen + 3),
                   SdoRec(g_port[ComPort].slot, CMD_PDO_WRITE, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_PDOWrite_Fast
// Порядок байтов как в PDOWrite (свапа Offset/DLen нет), завершающий байт = 1;
// без записи ожидания и отмены, после записи Sleep(1); ошибка записи
// пробрасывается (39/38).
//*****************************************************************************
WORD CALLBACK I7565CPM_PDOWrite_Fast(BYTE ComPort, WORD Cobid, BYTE Offset,
                                     BYTE DLen, BYTE *Data)
{
    BYTE node, tx[264];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    tx[0] = FRAME_MARK;
    tx[1] = (BYTE)(DLen + 6);
    tx[2] = CMD_PDO_WRITE;
    put_le16(tx, 3, Cobid);
    tx[5] = Offset;                               // порядок как в PDOWrite (свапа нет)
    tx[6] = DLen;
    memcpy(tx + 7, Data, DLen);
    tx[7 + DLen] = 1;
    result = ComWrite(ComPort, (WORD)(DLen + 8), tx);
    if (result != 0)
        return result;                            // [оригинал 0x180006866] 39/38
    Sleep(1);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDORemote — данные -> RData
//*****************************************************************************
WORD CALLBACK I7565CPM_PDORemote(BYTE ComPort, WORD Cobid, BYTE *DLen,
                                 BYTE *RData, BYTE BlockMode)
{
    BYTE node, status, params[1], rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    params[0] = 0;
    result = CmdData(ComPort, CMD_PDO_REMOTE, Cobid, 2, params, 1,
                SdoRec(g_port[ComPort].slot, CMD_PDO_REMOTE, Cobid),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0) {
        *DLen = (BYTE)rlen;                   // [оригинал] длина доставки — даже у кадра-статуса (0)
        return status;                        // [оригинал] статус устройства
    }
    if (result == 0) {
        *DLen = (BYTE)rlen;
        memcpy(RData, rdata, rlen);
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.02  Function: I7565CPM_PDORemote_Fast
//*****************************************************************************
WORD CALLBACK I7565CPM_PDORemote_Fast(BYTE ComPort, WORD Cobid)
{
    BYTE node, tx[6];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    tx[0] = FRAME_MARK;
    tx[1] = 4;
    tx[2] = CMD_PDO_REMOTE;
    put_le16(tx, 3, Cobid);
    tx[5] = 1;
    result = ComWrite(ComPort, 6, tx);
    if (result != 0)
        return result;                            // [оригинал 0x180006b74] 39/38
    Sleep(1);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_SetPDORemotePolling
//*****************************************************************************
WORD CALLBACK I7565CPM_SetPDORemotePolling(BYTE ComPort, BYTE PDOCnt, WORD *Cobid,
                                           WORD PollingTime, BYTE BlockMode)
{
    BYTE node, params[516];
    WORD i, result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    params[0] = PDOCnt;
    for (i = 0; i < PDOCnt; i++)
        put_le16(params, 1 + i * 2, Cobid[i]);
    put_le16(params, 1 + PDOCnt * 2, PollingTime);
    return CmdVoid(ComPort, CMD_SET_PDO_POLLING, 0, 0, params, (WORD)(PDOCnt * 2 + 3),
                   PdoRec(g_port[ComPort].slot, CMD_SET_PDO_POLLING, 0),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetPDOLastData
// Ответ: [флаг (0xFF = нет данных)][данные PDO]. [оригинал] доставка со
// статусом != 0 возвращает статус; флаг 0xFF при статусе 0 -> CPM_DataEmpty.
//*****************************************************************************
WORD CALLBACK I7565CPM_GetPDOLastData(BYTE ComPort, WORD Cobid, BYTE *IsNew,
                                      BYTE *DLen, BYTE *RData, BYTE BlockMode)
{
    BYTE node, status, rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, CMD_GET_PDO_LAST_DATA, Cobid, 2, NULL, 0,
                SdoRec(g_port[ComPort].slot, CMD_GET_PDO_LAST_DATA, Cobid),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0) {
        if (rdata[0] == 0xFF)
            return CPM_DataEmpty;                 // [оригинал] 15
        *IsNew = rdata[0];
        *DLen = (BYTE)(rlen - 1);
        memcpy(RData, rdata + 1, rlen - 1);
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_GetMultiPDOData
// Ответ: [n][IsNew[n]][DLen[n]][данные...]
// [protocol.md §8 п.2] LEN-байт кадра считается из исходного PDOCnt, а
// копируются только min(PDOCnt,25) COB-ID.
//*****************************************************************************
WORD CALLBACK I7565CPM_GetMultiPDOData(BYTE ComPort, BYTE PDOCnt, WORD *Cobid,
                                       BYTE *IsNew, BYTE *DLen, BYTE *Data,
                                       BYTE BlockMode)
{
    BYTE node, status, tx[64], buf[512] = {0};   // [оригинал] буфер обнулён
    BYTE n = PDOCnt;
    DWORD rlen;
    WORD i, result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    rec = PdoRec(g_port[ComPort].slot, CMD_GET_MULTI_PDO, 0);

    if (rec->flag == 1) {
        result = WaitResponse(ComPort, CMD_GET_MULTI_PDO, 0, BlockMode, &status, &rlen, buf);
        if (result == 0 && status != 0)
            return status;                            // [оригинал] статус устройства
        if (result == 0 && status == 0) {
            memcpy(IsNew, buf + 1, buf[0]);
            memcpy(DLen, buf + 1 + buf[0], buf[0]);
            memcpy(Data, buf + 1 + buf[0] * 2, rlen - buf[0] * 2 - 1);
        }
        return result;
    }

    tx[0] = FRAME_MARK;
    tx[1] = (BYTE)((PDOCnt + 1) * 2);             // [protocol.md §8 п.2] до clamp
    tx[2] = CMD_GET_MULTI_PDO;
    if (n > 0x19) n = 0x19;                       // максимум 25 PDO
    tx[3] = n;
    for (i = 0; i < n; i++)
        put_le16(tx, 4 + i * 2, Cobid[i]);
    MarkPending(rec);
    result = ComWrite(ComPort, (WORD)((n + 2) * 2), tx);
    if (result != 0)
        return result;
    c = CancelRequest(ComPort, CMD_GET_MULTI_PDO, 0);
    if (c != 0)
        return c;
    if (!BlockMode)
        return CPM_Processing;                    // [оригинал] 41

    for (;;) {
        result = CheckResponse(ComPort, CMD_GET_MULTI_PDO, 0, &status, &rlen, buf);
        if (result == CPM_NoError) break;
        if (result == CPM_Processing) {
            c = CancelRequest(ComPort, CMD_GET_MULTI_PDO, 0);
            if (c != 0)
                return c;
            Sleep(1);
            continue;
        }
        if (result != CPM_Wait) return result;
        Sleep(1);
    }
    if (status != 0)
        return status;                                // [оригинал] статус устройства
    if (status == 0) {
        memcpy(IsNew, buf + 1, n);
        memcpy(DLen, buf + 1 + n, n);
        memcpy(Data, buf + 1 + n * 2, rlen - n * 2 - 1);
    }
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetRxPDOID / GetTxPDOID
// *PDO_Cnt = длина/2 (число WORD), Id_List <- данные как есть — разбор при
// доставке при любом статусе: у кадра-статуса len = 0, поэтому *PDO_Cnt = 0,
// а возвращается байт статуса устройства [оригинал 0x1800075a9].
//*****************************************************************************
static WORD GetPdoIdList(BYTE ComPort, BYTE Node, BYTE cmd,
                         BYTE *PDO_Cnt, WORD *Id_List, BYTE BlockMode)
{
    BYTE node, status, data[1100] = {0};      // [оригинал] буфер обнулён (BYTE data[512] = {0})
    DWORD len;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, cmd, Node, 1, NULL, 0,
                PdoRec(g_port[ComPort].slot, cmd, Node),
                BlockMode, false, data, &len, &status);
    if (result == 0) {
        *PDO_Cnt = (BYTE)(len >> 1);
        memcpy(Id_List, data, len);
        return status;
    }
    return result;
}

WORD CALLBACK I7565CPM_GetRxPDOID(BYTE ComPort, BYTE Node, BYTE *PDO_Cnt,
                                  WORD *Id_List, BYTE BlockMode)
{
    return GetPdoIdList(ComPort, Node, CMD_GET_RX_PDO_ID, PDO_Cnt, Id_List, BlockMode);
}

WORD CALLBACK I7565CPM_GetTxPDOID(BYTE ComPort, BYTE Node, BYTE *PDO_Cnt,
                                  WORD *Id_List, BYTE BlockMode)
{
    return GetPdoIdList(ComPort, Node, CMD_GET_TX_PDO_ID, PDO_Cnt, Id_List, BlockMode);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InstallPDO
//*****************************************************************************
WORD CALLBACK I7565CPM_InstallPDO(BYTE ComPort, BYTE Node, WORD Cobid, BYTE RxTx,
                                  WORD PDO_No, BYTE BlockMode)
{
    BYTE node, params[6];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = RxTx;
    put_le16(params, 3, PDO_No);
    return CmdVoid(ComPort, CMD_INSTALL_PDO, Node, 1, params, 5,
                   PdoRec(g_port[ComPort].slot, CMD_INSTALL_PDO, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_DynamicPDO
// TX: {':',10,0x33,Node,LE16(Cobid),RxTx,Entry,LE32(EntryData)} — в кадре
// идёт ПАРАМЕТР Node, запись ожидания и отмена — по Cobid.
//*****************************************************************************
WORD CALLBACK I7565CPM_DynamicPDO(BYTE ComPort, BYTE Node, WORD Cobid, BYTE RxTx,
                                  BYTE Entry, DWORD EntryData, BYTE BlockMode)
{
    BYTE node, status, params[8], tx[12];
    WORD n, result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    rec = SdoRec(g_port[ComPort].slot, CMD_DYNAMIC_PDO, Cobid);

    if (rec->flag == 1) {                         // запрос уже в полёте
        result = WaitResponse(ComPort, CMD_DYNAMIC_PDO, Cobid, BlockMode, &status, NULL, NULL);
        if (result != 0)
            return result;
        return status;
    }

    put_le16(params, 0, Cobid);
    params[2] = RxTx;
    params[3] = Entry;
    put_le32(params, 4, EntryData);
    n = BuildFrame(tx, CMD_DYNAMIC_PDO, Node, 1, params, 8);
    MarkPending(rec);
    result = ComWrite(ComPort, n, tx);
    if (result != 0)
        return result;
    c = CancelRequest(ComPort, CMD_DYNAMIC_PDO, Cobid);
    if (c != 0)
        return c;
    if (!BlockMode)
        return CPM_Processing;
    result = WaitResponse(ComPort, CMD_DYNAMIC_PDO, Cobid, BlockMode, &status, NULL, NULL);
    if (result != 0)
        return result;
    return status;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemovePDO
//*****************************************************************************
WORD CALLBACK I7565CPM_RemovePDO(BYTE ComPort, BYTE Node, WORD Cobid, BYTE Entry,
                                 BYTE BlockMode)
{
    BYTE node, params[3];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = Entry;
    return CmdVoid(ComPort, CMD_REMOVE_PDO, Node, 1, params, 3,
                   PdoRec(g_port[ComPort].slot, CMD_REMOVE_PDO, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangePDOID
//*****************************************************************************
WORD CALLBACK I7565CPM_ChangePDOID(BYTE ComPort, WORD Old_Cobid, WORD New_Cobid,
                                   BYTE BlockMode)
{
    BYTE node, params[4];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Old_Cobid);
    put_le16(params, 2, New_Cobid);
    // TX без id-байта: {':',5,0x32,LE16(Old),LE16(New)}; запись — по New
    return CmdVoid(ComPort, CMD_CHANGE_PDO_ID, New_Cobid, 0, params, 4,
                   SdoRec(g_port[ComPort].slot, CMD_CHANGE_PDO_ID, New_Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetPDOMapInfo
// Ответ: [LE16(PDONo)][RxTx][TxType][LE16(EventTimer)][EntryCnt][map×LE32].
// Запись одна (mark и wait по одному COB-ID); [оригинал] non-block после
// отправки -> CPM_Processing (41), доставка со статусом != 0 -> статус.
//*****************************************************************************
WORD CALLBACK I7565CPM_GetPDOMapInfo(BYTE ComPort, WORD Cobid, WORD *PDONo, BYTE *RxTx,
                                     BYTE *Tx_Type, WORD *Event_Timer, BYTE *Entry_Cnt,
                                     DWORD *Map_Data, BYTE BlockMode)
{
    BYTE slot, node, status, tx[5], rdata[1100] = {0};   // [оригинал] буфер обнулён (512 Б)
    DWORD rlen;
    WORD result, c;
    REQ_REC *rec;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    slot = g_port[ComPort].slot;
    rec = SdoRec(slot, CMD_GET_PDO_MAP_INFO, Cobid);

    if (rec->flag == 1) {
        result = WaitResponse(ComPort, CMD_GET_PDO_MAP_INFO, Cobid, BlockMode, &status, &rlen, rdata);
        if (result == 0 && status != 0)
            return status;
        if (result == 0 && status == 0)
            goto parse;
        return result;
    }

    tx[0] = FRAME_MARK; tx[1] = 3;
    tx[2] = CMD_GET_PDO_MAP_INFO;
    put_le16(tx, 3, Cobid);
    MarkPending(rec);
    result = ComWrite(ComPort, 5, tx);
    if (result != 0)
        return result;
    c = CancelRequest(ComPort, CMD_GET_PDO_MAP_INFO, Cobid);
    if (c != 0)
        return c;
    if (!BlockMode)
        return CPM_Processing;                    // [оригинал] 41
    result = WaitResponse(ComPort, CMD_GET_PDO_MAP_INFO, Cobid, BlockMode, &status, &rlen, rdata);
    if (result != 0)
        return result;
    if (status != 0)
        return status;
parse:
    *PDONo = get_le16(rdata, 0);
    *RxTx = rdata[2];
    *Tx_Type = rdata[3];
    *Event_Timer = get_le16(rdata, 4);
    *Entry_Cnt = rdata[6];
    memcpy(Map_Data, rdata + 7, *Entry_Cnt * 4);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_InstallPDO_List
//*****************************************************************************
WORD CALLBACK I7565CPM_InstallPDO_List(BYTE ComPort, BYTE Node, WORD Cobid, BYTE RxTx,
                                       WORD PDO_No, BYTE Tx_Type, WORD Event_Timer,
                                       BYTE EntryUse, DWORD *EntryData, BYTE BlockMode)
{
    BYTE node, params[1032];
    WORD i, result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = RxTx;
    put_le16(params, 3, PDO_No);
    params[5] = Tx_Type;
    put_le16(params, 6, Event_Timer);
    params[8] = EntryUse;
    for (i = 0; i < EntryUse; i++)
        put_le32(params, 9 + i * 4, EntryData[i]);
    return CmdVoid(ComPort, CMD_INSTALL_PDO_LIST, Node, 1, params, (WORD)(9 + EntryUse * 4),
                   PdoRec(g_port[ComPort].slot, CMD_INSTALL_PDO_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_RemovePDO_List
//*****************************************************************************
WORD CALLBACK I7565CPM_RemovePDO_List(BYTE ComPort, BYTE Node, WORD Cobid, BYTE Entry,
                                      BYTE BlockMode)
{
    BYTE node, params[3];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    params[2] = Entry;
    return CmdVoid(ComPort, CMD_REMOVE_PDO_LIST, Node, 1, params, 3,
                   PdoRec(g_port[ComPort].slot, CMD_REMOVE_PDO_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOUseEntry
//*****************************************************************************
WORD CALLBACK I7565CPM_PDOUseEntry(BYTE ComPort, WORD Cobid, BYTE Entry, BYTE BlockMode)
{
    BYTE node, params[2];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    params[0] = Entry;                                // TX: {':',4,0x34,LE16(Cobid),Entry}
    return CmdVoid(ComPort, CMD_PDO_USE_ENTRY, Cobid, 2, params, 1,
                   SdoRec(g_port[ComPort].slot, CMD_PDO_USE_ENTRY, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOTxType
//*****************************************************************************
WORD CALLBACK I7565CPM_PDOTxType(BYTE ComPort, WORD Cobid, BYTE Tx_Type, BYTE BlockMode)
{
    BYTE node, params[2];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    params[0] = Tx_Type;                              // TX: {':',4,0x35,LE16(Cobid),TxType}
    return CmdVoid(ComPort, CMD_PDO_TX_TYPE, Cobid, 2, params, 1,
                   SdoRec(g_port[ComPort].slot, CMD_PDO_TX_TYPE, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_PDOEventTimer
//*****************************************************************************
WORD CALLBACK I7565CPM_PDOEventTimer(BYTE ComPort, WORD Cobid, WORD Timer, BYTE BlockMode)
{
    BYTE node, params[3];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Timer);                       // TX: {':',5,0x36,LE16(Cobid),LE16(Timer)}
    return CmdVoid(ComPort, CMD_PDO_EVENT_TIMER, Cobid, 2, params, 2,
                   SdoRec(g_port[ComPort].slot, CMD_PDO_EVENT_TIMER, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.03  Function: I7565CPM_PDOInhibitTime
//*****************************************************************************
WORD CALLBACK I7565CPM_PDOInhibitTime(BYTE ComPort, WORD Cobid, WORD Time, BYTE BlockMode)
{
    BYTE node, params[3];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Time);                        // TX: {':',5,0x3A,LE16(Cobid),LE16(Time)}
    return CmdVoid(ComPort, CMD_PDO_INHIBIT_TIME, Cobid, 2, params, 2,
                   SdoRec(g_port[ComPort].slot, CMD_PDO_INHIBIT_TIME, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangeSYNCID
//*****************************************************************************
WORD CALLBACK I7565CPM_ChangeSYNCID(BYTE ComPort, BYTE Node, WORD Cobid, BYTE BlockMode)
{
    BYTE node, params[2];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ComPort, CMD_CHANGE_SYNC_ID, Node, 1, params, 2,
                   PdoRec(g_port[ComPort].slot, CMD_CHANGE_SYNC_ID, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetSYNC_List
//*****************************************************************************
WORD CALLBACK I7565CPM_SetSYNC_List(BYTE ComPort, BYTE Node, WORD Cobid, BYTE BlockMode)
{
    BYTE node, params[2];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ComPort, CMD_SET_SYNC_LIST, Node, 1, params, 2,
                   PdoRec(g_port[ComPort].slot, CMD_SET_SYNC_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetSYNCID — *Cobid <- LE16(data)
//*****************************************************************************
WORD CALLBACK I7565CPM_GetSYNCID(BYTE ComPort, BYTE Node, WORD *Cobid, BYTE BlockMode)
{
    BYTE node, status, rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, CMD_GET_SYNC_ID, Node, 1, NULL, 0,
                PdoRec(g_port[ComPort].slot, CMD_GET_SYNC_ID, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Cobid = get_le16(rdata, 0);
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SendSYNCMsg
//*****************************************************************************
WORD CALLBACK I7565CPM_SendSYNCMsg(BYTE ComPort, WORD Cobid, WORD Timer,
                                   DWORD Times, BYTE BlockMode)
{
    BYTE node, params[8];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    put_le16(params, 2, Timer);
    put_le32(params, 4, Times);
    return CmdVoid(ComPort, CMD_SEND_SYNC_MSG, Cobid, 0, params, 8,
                   SdoRec(g_port[ComPort].slot, CMD_SEND_SYNC_MSG, Cobid),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetCyclicSYNCInfo
// Ответ: 5 записей {LE16(Cobid), LE16(Timer), LE32(Times)}; разбор при
// доставке при любом статусе: всегда 5 записей, у кадра-статуса — нули
// (буфер обнулён, в оригинале BYTE rdata[100] = {0}), возвращается байт
// статуса устройства [оригинал 0x180009d26].
//*****************************************************************************
WORD CALLBACK I7565CPM_GetCyclicSYNCInfo(BYTE ComPort, WORD *Cobid, WORD *Timer,
                                         DWORD *Times, BYTE BlockMode)
{
    BYTE node, status, rdata[1100] = {0};
    DWORD rlen;
    WORD i, result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, CMD_GET_CYCLIC_SYNC, 0, 0, NULL, 0,
                PdoRec(g_port[ComPort].slot, CMD_GET_CYCLIC_SYNC, 0),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0) {
        for (i = 0; i < 5; i++) {
            Cobid[i] = get_le16(rdata, i * 8 + 0);
            Timer[i] = get_le16(rdata, i * 8 + 2);
            Times[i] = get_le32(rdata, i * 8 + 4);
        }
        return status;
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_ChangeEMCYID
//*****************************************************************************
WORD CALLBACK I7565CPM_ChangeEMCYID(BYTE ComPort, BYTE Node, WORD Cobid, BYTE BlockMode)
{
    BYTE node, params[2];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ComPort, CMD_CHANGE_EMCY_ID, Node, 1, params, 2,
                   PdoRec(g_port[ComPort].slot, CMD_CHANGE_EMCY_ID, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SetEMCY_List
//*****************************************************************************
WORD CALLBACK I7565CPM_SetEMCY_List(BYTE ComPort, BYTE Node, WORD Cobid, BYTE BlockMode)
{
    BYTE node, params[2];
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    put_le16(params, 0, Cobid);
    return CmdVoid(ComPort, CMD_SET_EMCY_LIST, Node, 1, params, 2,
                   PdoRec(g_port[ComPort].slot, CMD_SET_EMCY_LIST, Node),
                   BlockMode, false);
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_GetEMCYID — *Cobid <- LE16(data)
//*****************************************************************************
WORD CALLBACK I7565CPM_GetEMCYID(BYTE ComPort, BYTE Node, WORD *Cobid, BYTE BlockMode)
{
    BYTE node, status, rdata[1100];
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    result = CmdData(ComPort, CMD_GET_EMCY_ID, Node, 1, NULL, 0,
                PdoRec(g_port[ComPort].slot, CMD_GET_EMCY_ID, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && status == 0)
        *Cobid = get_le16(rdata, 0);
    return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_ReadLastEMCY
// Ответ: [IsNew][EMCY 8 байт]; IsNew == 0xFF — данных нет -> CPM_DataEmpty (15).
// При установленном EMCY ISR *IsNew принудительно = 0 (поведение оригинала
// FUN_18000A560).
//*****************************************************************************
WORD CALLBACK I7565CPM_ReadLastEMCY(BYTE ComPort, BYTE Node, BYTE *IsNew,
                                    BYTE *RData, BYTE BlockMode)
{
    BYTE slot, node, status, rdata[1100] = {0}; // [оригинал] буфер обнулён (BYTE rdata[10] = {0})
    DWORD rlen;
    WORD result;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    slot = g_port[ComPort].slot;
    result = CmdData(ComPort, CMD_READ_LAST_EMCY, Node, 1, NULL, 0,
                PdoRec(slot, CMD_READ_LAST_EMCY, Node),
                BlockMode, false, rdata, &rlen, &status);
    if (result == 0 && status != 0)
        return status;                                // [оригинал] статус устройства
    if (result == 0 && rdata[0] == 0xFF)
        return CPM_DataEmpty;                     // [оригинал 0x18000a7fc] EMCY нет — 15
    if (result == 0) {
        *IsNew = rdata[0];
        if (g_isr[ISR_EMCY][slot] != NULL)
            *IsNew = 0;
        memcpy(RData, rdata + 1, rlen - 1);
    }
    return result;
}

//*****************************************************************************
// Driver Version: 2.01  Function: I7565CPM_EDS_Load — см. §10
//*****************************************************************************

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_SDOReadFile
// Читает данные сегментированного SDO-чтения из временного файла
// "%d_%d_%04X_%02X.seg" (slot, Node, Index, SubIndex) в текущем каталоге.
// Чтение ещё идёт -> CPM_Wait (40); файла нет -> CPM_DataEmpty (15);
// Start >= размер файла -> CPM_SegLenErr (22).
//*****************************************************************************
WORD CALLBACK I7565CPM_SDOReadFile(BYTE ComPort, BYTE Node, WORD Index, BYTE SubIndex,
                                   DWORD Start, DWORD Len, DWORD *RDLen, BYTE *RData)
{
    BYTE slot = g_port[ComPort].slot;
    char name[0x32];
    FILE *f;
    long flen;

    if (CheckMaster(ComPort, NULL) != 0)
        return CPM_MasterNotInit;

    if (PdoRec(slot, CMD_SDO_READ, Node)->flag == 1)
        return CPM_Wait;                          // 40 — чтение ещё идёт (0x1800017b3)

    sprintf(name, "%d_%d_%04X_%02X.seg", slot, Node, Index, SubIndex);   // слот, не порт (0x1800017d1)
    f = fopen(name, "rb");
    if (!f)
        return CPM_DataEmpty;
    fseek(f, 0, SEEK_END);
    flen = ftell(f);
    if (Start >= (DWORD)flen) {
        fclose(f);
        return CPM_SegLenErr;                     // 22 (0x180001839)
    }
    if ((DWORD)flen < Start + Len)
        *RDLen = (DWORD)flen - Start;
    else
        *RDLen = Len;
    fseek(f, (long)Start, SEEK_SET);
    fread(RData, 1, *RDLen, f);
    fclose(f);
    return CPM_NoError;
}

//=========================================================================//
// §9. ISR И ОЧЕРЕДИ СОБЫТИЙ                                               //
//=========================================================================//

// Установка/снятие ISR. Slave-ISR (SDO/PDO) требуют Node != 0 (slave-режим).

static WORD InstallIsr(BYTE ComPort, int group, CPM_ISR fn, int slaveOnly)
{
    BYTE slot = g_port[ComPort].slot;
    if (CheckMaster(ComPort, NULL) != 0)
        return CPM_MasterNotInit;
    if (g_isr[group][slot] != NULL)
        return CPM_NoError;                       // слот занят — 0 без проверки Node (0x180001abd)
    if (slaveOnly && g_nodeId[slot] == 0)
        return CPM_NodeErr;
    g_isr[group][slot] = fn;
    return CPM_NoError;
}

static WORD RemoveIsr(BYTE ComPort, int group, int slaveOnly)
{
    BYTE slot = g_port[ComPort].slot;
    if (CheckMaster(ComPort, NULL) != 0)
        return CPM_MasterNotInit;
    if (slaveOnly && g_nodeId[slot] == 0)
        return CPM_NodeErr;
    g_isr[group][slot] = NULL;
    return CPM_NoError;
}

WORD CALLBACK I7565CPM_InstallBootUpISR(BYTE ComPort, void (*BOOTISR)())
{
    return InstallIsr(ComPort, ISR_BOOTUP, BOOTISR, 0);
}
WORD CALLBACK I7565CPM_RemoveBootUpISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_BOOTUP, 0);
}
WORD CALLBACK I7565CPM_InstallEMCYISR(BYTE ComPort, void (*EMCYISR)())
{
    return InstallIsr(ComPort, ISR_EMCY, EMCYISR, 0);
}
WORD CALLBACK I7565CPM_RemoveEMCYISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_EMCY, 0);
}
WORD CALLBACK I7565CPM_InstallNMTErrISR(BYTE ComPort, void (*NMTERRISR)())
{
    return InstallIsr(ComPort, ISR_NMTERR, NMTERRISR, 0);
}
WORD CALLBACK I7565CPM_RemoveNMTErrISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_NMTERR, 0);
}
WORD CALLBACK I7565CPM_InstallReadSDOISR(BYTE ComPort, void (*RSDOISR)())
{
    return InstallIsr(ComPort, ISR_READSDO, RSDOISR, 1);
}
WORD CALLBACK I7565CPM_RemoveReadSDOISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_READSDO, 1);
}
WORD CALLBACK I7565CPM_InstallWriteSDOISR(BYTE ComPort, void (*WSDOISR)())
{
    return InstallIsr(ComPort, ISR_WRITESDO, WSDOISR, 1);
}
WORD CALLBACK I7565CPM_RemoveWriteSDOISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_WRITESDO, 1);
}
WORD CALLBACK I7565CPM_InstallRxPDOISR(BYTE ComPort, void (*RXPDOISR)())
{
    return InstallIsr(ComPort, ISR_RXPDO, RXPDOISR, 1);
}
WORD CALLBACK I7565CPM_RemoveRxPDOISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_RXPDO, 1);
}
WORD CALLBACK I7565CPM_InstallRemotePDOISR(BYTE ComPort, void (*REMOTEPDOISR)())
{
    return InstallIsr(ComPort, ISR_REMOTEPDO, REMOTEPDOISR, 1);
}
WORD CALLBACK I7565CPM_RemoveRemotePDOISR(BYTE ComPort)
{
    return RemoveIsr(ComPort, ISR_REMOTEPDO, 1);
}

// События (чтение очередей). При отсутствии данных — CPM_DataEmpty (15).
// Элемент снимается с tail ещё до поиска порта (как в оригинале).

static WORD PopEventPort(BYTE storedSlot, BYTE *ComPort)
{
    int i;
    for (i = 0; i < 256; i++) {
        if (g_port[i].slot == storedSlot) {
            *ComPort = (BYTE)i;
            return CPM_NoError;
        }
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetBootUpNodeAfterAdd(BYTE *ComPort, BYTE *Node)
{
    if (g_bootTail != g_bootHead) {
        BYTE slot = g_qBoot[g_bootTail].slot;
        *Node = g_qBoot[g_bootTail].node;
        g_bootTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetEMCYData(BYTE *ComPort, BYTE *Node, BYTE *Data)
{
    // [особенность оригинала] FireEvent копирует 9 байт кадра «как есть»,
    // а геттер трактует b[0] как узел и b[1..8] как данные — реальный
    // порядок полей в кадре: [узел][8 байт EMCY].
    if (g_emcyTail != g_emcyHead) {
        BYTE slot = g_qEmcy[g_emcyTail].slot;
        *Node = g_qEmcy[g_emcyTail].b[0];
        memcpy(Data, &g_qEmcy[g_emcyTail].b[1], 8);
        g_emcyTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetNMTError(BYTE *ComPort, BYTE *Node, BYTE *NMTErrMode)
{
    if (g_nmtTail != g_nmtHead) {
        BYTE slot = g_qNmt[g_nmtTail].slot;
        *Node = g_qNmt[g_nmtTail].node;
        *NMTErrMode = g_qNmt[g_nmtTail].mode;
        g_nmtTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetMasterReadSDOEvent(BYTE *ComPort, WORD *Index, BYTE *SubIndex)
{
    if (g_rsdoTail != g_rsdoHead) {
        BYTE slot = g_qRsdo[g_rsdoTail].slot;
        *Index = g_qRsdo[g_rsdoTail].index;
        *SubIndex = g_qRsdo[g_rsdoTail].sub;
        g_rsdoTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetMasterWriteSDOEvent(BYTE *ComPort, WORD *Index, BYTE *SubIndex,
                                              BYTE *WLen, BYTE *WData)
{
    // [особенность оригинала] геттер читает индекс/сабиндекс со смещения 1:
    // d[0] пропускается, idx = d[1..2], sub = d[3], данные = d[4..]
    if (g_wsdoTail != g_wsdoHead) {
        BYTE slot = g_qWsdo[g_wsdoTail].slot;
        BYTE L = g_qWsdo[g_wsdoTail].len;
        BYTE *d = g_qWsdo[g_wsdoTail].d;
        *WLen = (BYTE)(L - 4);
        *Index = get_le16(d, 1);
        *SubIndex = d[3];
        memcpy(WData, d + 4, *WLen);
        g_wsdoTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetMasterRemotePDOEvent(BYTE *ComPort, WORD *CobId)
{
    if (g_rpdoTail != g_rpdoHead) {
        BYTE slot = g_qRpdo[g_rpdoTail].slot;
        *CobId = g_qRpdo[g_rpdoTail].cobid;
        g_rpdoTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

WORD CALLBACK I7565CPM_GetMasterRxPDOEvent(BYTE *ComPort, WORD *CobId,
                                           BYTE *WLen, BYTE *WData)
{
    if (g_xpdoTail != g_xpdoHead) {
        BYTE slot = g_qXpdo[g_xpdoTail].slot;
        *CobId = g_qXpdo[g_xpdoTail].cobid;
        *WLen = g_qXpdo[g_xpdoTail].len;
        memcpy(WData, g_qXpdo[g_xpdoTail].d, *WLen);
        g_xpdoTail++;
        return PopEventPort(slot, ComPort);
    }
    return CPM_DataEmpty;
}

//*****************************************************************************
// Ответы slave-режима мастера (Node > 0). Дождаться подтверждения устройства
// через записи событий 0x41/0x42.
//*****************************************************************************

WORD CALLBACK I7565CPM_ResponseMasterSDO(BYTE ComPort, BYTE ResType, WORD Index,
                                         BYTE SubIndex, BYTE Len, BYTE *Data)
{
    BYTE slot, node, tx[11];
    EVT_REC *evt;
    WORD result, c;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    slot = g_port[ComPort].slot;
    if (ResType == 0 && (Len < 1 || Len > 4))
        return CPM_DataLenErr;                    // [оригинал] 36

    tx[0] = FRAME_MARK; tx[1] = 9; tx[2] = CMD_RESP_MASTER_SDO;
    if (ResType == 0)
        tx[3] = (BYTE)(0x43 | ((4 - Len) << 2));  // Len 1..4 => 0x4F/0x4B/0x47/0x43
    else
        tx[3] = 0x60;                             // write-response
    put_le16(tx, 4, Index);
    tx[6] = SubIndex;
    memcpy(tx + 7, Data, Len);

    evt = &g_evt[slot * 3 + 1];                     // запись события 0x41
    evt->flag = 1;
    evt->t0 = GetTickCount();
    result = ComWrite(ComPort, 11, tx);
    if (result != 0)
        return result;
    c = CancelRequest(ComPort, CMD_RESP_MASTER_SDO, 0);
    if (c != 0)
        return c;
    return WaitAck(ComPort, CMD_RESP_MASTER_SDO);
}

WORD CALLBACK I7565CPM_ResponseMasterPDO(BYTE ComPort, WORD CobId, BYTE Len, BYTE *Data)
{
    BYTE slot, node, tx[14];
    EVT_REC *evt;
    WORD result, c;

    if ((result = CheckMaster(ComPort, &node)) != 0)
        return result;
    slot = g_port[ComPort].slot;

    tx[0] = FRAME_MARK;
    tx[1] = (BYTE)(Len + 4);
    tx[2] = CMD_RESP_MASTER_PDO;
    put_le16(tx, 3, CobId);
    tx[5] = Len;
    memcpy(tx + 6, Data, Len);

    evt = &g_evt[slot * 3 + 2];                     // запись события 0x42
    evt->flag = 1;
    evt->t0 = GetTickCount();
    result = ComWrite(ComPort, (WORD)(Len + 6), tx);
    if (result != 0)
        return result;
    c = CancelRequest(ComPort, CMD_RESP_MASTER_PDO, 0);
    if (c != 0)
        return c;
    return WaitAck(ComPort, CMD_RESP_MASTER_PDO);
}

//=========================================================================//
// §10. EDS-КОНФИГУРАТОР                                                   //
//=========================================================================//

// Загружает EDS-файл и в фоне (или в текущем потоке при BlockMode=1)
// настраивает узел: AddNode -> [1005] SYNC -> [1014] EMCY -> RPDO 0x1400+i
// -> TPDO 0x1800+i. Код в g_syncStatus: 0=ok, 0x28=выполняется,
// 0x32=файл не прочитан, 0x33=нет секции [1000].
// BlockMode=0 — как остальные неблокирующие вызовы: запуск потока ->
// CPM_Processing (41), пока выполняется -> CPM_Wait (40), затем итог
// из g_syncStatus (0 либо код ошибки). Утилита CPMUtility опрашивает
// именно эти коды (40/41 -> повтор по таймеру), см. docs/utility_scenarios.md.
WORD CALLBACK I7565CPM_EDS_Load(BYTE ComPort, BYTE Node, char *FilePath,
                                WORD DelayTime, WORD ResTimeout, BYTE BlockMode)
{
    BYTE slot = g_port[ComPort].slot;
    EDS_PARAM *edsParam;
    size_t n;

    if (CheckMaster(ComPort, NULL) != 0)
        return CPM_MasterNotInit;

    edsParam = &g_edsParam[slot];
    if (((char *)FilePath)[0] == '\0' || ((char *)FilePath)[1] == '\0') {
        // широкая строка — преобразовать (оригинал wcstombs_s; её результат
        // не проверяется — 0x18000b946: файл просто не найдётся, статус 0x32)
        wcstombs_s(&n, edsParam->path, 0x100, (const wchar_t *)FilePath, _TRUNCATE);
    } else {
        memcpy(edsParam->path, FilePath, strlen(FilePath));   // как в оригинале: без NUL
    }
    edsParam->slot = slot;
    edsParam->node = Node;
    edsParam->delay = DelayTime;
    edsParam->timeout = ResTimeout;

    if (!BlockMode) {
        // [asm 0xba31] статус читается ДО KillSyncThread; '(' -> CPM_Wait (40)
        WORD saved = g_syncStatus[slot];
        if (saved != 0) {
            if (saved == DEV_PROCESSING)
                return CPM_Wait;                  // 40 — уже выполняется (async)
            KillSyncThread(ComPort);
            return saved;
        }
        if (g_syncThread[slot] == 0) {
            g_syncStatus[slot] = DEV_PROCESSING;
            g_syncThread[slot] = CreateThread(NULL, 0, EdsThreadProc,
                                              &g_port[ComPort], 0, NULL);
            return CPM_Processing;                // [asm 0xba77] mov eax,0x29 — запущено
        }
    } else {
        WORD saved = g_syncStatus[slot];
        if (saved == DEV_PROCESSING) {
            while (g_syncStatus[slot] == DEV_PROCESSING)
                Sleep(1);
            saved = g_syncStatus[slot];           // перечитать итог конфигурации
            KillSyncThread(ComPort);
            return saved;
        }
        if (saved != 0) {
            // [оригинал] «липкий» статус: 50/51… держится до следующего запуска
            KillSyncThread(ComPort);
            return saved;
        }
        if (g_syncThread[slot] == 0) {
            ConfigureFromEDS(ComPort, slot);
            // [asm 0xba26] block-путь возвращает g_syncStatus после конфигурации
            return g_syncStatus[slot];
        }
    }
    KillSyncThread(ComPort);
    return CPM_NoError;
}

//*****************************************************************************
// Driver Version: 2.00  Function: I7565CPM_EDS_Load helpers
//*****************************************************************************

typedef struct {
    char   path[0x100];
    char  *data;      // содержимое файла
    DWORD  size;
    DWORD  nodeId;    // node-id для подстановки $NODEID
} EDS_FILE;

static void EdsInit(EDS_FILE *evt, const char *path)
{
    memset(evt->path, 0, 0x100);
    strcpy(evt->path, path);                        // оригинал без ограничения длины
    evt->size = 0;
}

static void EdsLoadFile(EDS_FILE *evt)
{
    FILE *f;
    char tmp[1000];
    size_t n;
    DWORD total = 0;

    evt->data = NULL;
    evt->size = 0;
    if (fopen_s(&f, evt->path, "r") != 0)
        return;
    while (!feof(f)) {
        n = fread(tmp, 1, 1000, f);
        if (ferror(f)) { fclose(f); return; }
        total += (DWORD)n;
    }
    evt->size = total;
    fseek(f, 0, SEEK_SET);
    evt->data = (char *)malloc(total);
    if (evt->data) {
        fread(evt->data, 1, total, f);
        fclose(f);
    }
}

// Поиск значения ключа в секции EDS. Возвращает длину значения (0 = не найдено).
static WORD EdsGetValue(EDS_FILE *evt, const char *section, const char *key, char *out)
{
    char *pSec, *pKey, *pBr, *pEq, *pNl, *p;
    size_t lSec = strlen(section), lKey = strlen(key);
    WORD n;

    pSec = strstr(evt->data, section);
    if (!pSec) return 0;
    pBr = strstr(pSec + lSec, "[");
    pKey = strstr(pSec + lSec, key);
    if (!pKey) return 0;
    if (!pBr && pKey) return 0;
    pEq = strstr(pKey + lKey, "=");
    if (!pEq) return 0;
    p = pEq + 1;
    pNl = strstr(p, "\n");
    if (!pNl) return 0;
    while (p < pNl && *p == ' ') p++;
    n = (WORD)(pNl - p);
    memcpy(out, p, n);
    out[n] = 0;
    return n;
}

// Разбор значения с поддержкой "$NODEID+0x600" / "$nodeid+600" / "$NodeID +
// 0x200" (регистр каждого символа не важен) / "0x600+$NODEID" (число до '+') /
// "0x1A" / "42".
// Возврат оригинала (FUN_1800024c0): 0 — значение разобрано, *out записано;
// 0x33 — '$' стоит не перед словом NODEID, либо '$NODEID' найден (node != 0),
// а '+' в строке нет — тогда *out не меняется. Не числовая строка ошибкой
// не считается (strtoul даёт 0).
static WORD EdsParseValue(EDS_FILE *evt, const char *s, DWORD *out)
{
    static const char up[6] = { 'N', 'O', 'D', 'E', 'I', 'D' };
    static const char lo[6] = { 'n', 'o', 'd', 'e', 'i', 'd' };
    char buf[32] = {0};
    const char *p = s;
    BYTE add = 0;
    size_t i, k, from, n = strlen(s);

    for (i = 0; i < n; i++) {
        if (s[i] != '$')
            continue;
        for (k = 0; k < 6; k++) {                 // посимвольно, регистр не важен
            if (s[i + 1 + k] != up[k] && s[i + 1 + k] != lo[k])
                return 0x33;                      // '$' не перед NODEID (0x1800025be)
        }
        add = (BYTE)evt->nodeId;
        break;
    }
    if (add) {
        p = NULL;
        for (i = 0; i < n; i++) {
            if (s[i] == '+') {
                p = s + i + 1;
                while (*p == ' ') p++;
                break;
            }
        }
        if (!p)
            return 0x33;                          // '$NODEID' без '+' — *out не меняется (0x1800025be)
    }
    if (*p == '$') {                              // "<число>+$NODEID": число стоит до '+'
        from = (s[0] == '0' && s[1] == 'x') ? 2 : 0;
        for (i = from; i < n && s[i] != ' ' && s[i] != '+'; i++)
            ;
        if (i - from >= sizeof(buf))
            return 0x33;
        memcpy(buf, s + from, i - from);
        *out = strtoul(buf, NULL, from ? 16 : 10) + add;
        return 0;
    }
    *out = strtoul((p[0] == '0' && p[1] == 'x') ? p + 2 : p, NULL,
                   (p[0] == '0' && p[1] == 'x') ? 16 : 10) + add;
    return 0;
}

// Установка одного PDO из EDS-секций: параметры связи — [base+i]
// (COB-ID sub1, transmission type sub2, (TPDO) event timer sub5),
// а MAPPING — из ПАРНОЙ секции [base+0x200+i] ([1600+i]/[1A00+i]):
// число записей из её sub0, значения из её sub1..N.
// Возврат: 1 — секции [base+i sub1] нет: список PDO закончился (оригинал
// 0x18000aecc / 0x18000b31e), 0 — PDO установлен либо пропущен.
static int EdsInstallPdo(BYTE port, BYTE node, WORD baseIdx, WORD pdoNo,
                         BYTE rxTx, EDS_FILE *eds)
{
    char sec[20], valueBuf[100] = {0};        // [оригинал] обнулённый буфер 100 Б
    WORD mapIdx = baseIdx + 0x200;
    DWORD cobid = 0, txType = 0xFF, evTimer = 0, cnt, map[8];
    WORD j;

    sprintf(sec, "[%04Xsub1]", baseIdx);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0)
        return 1;                             // конец списка PDO
    if (EdsParseValue(eds, valueBuf, &cobid) != 0)
        return 0;                             // 0x18000af17: значение не разобрано — PDO пропускается
    memset(map, 0, sizeof(map));
    if (cobid >= 0x800 || cobid == 0)
        return 0;

    sprintf(sec, "[%04Xsub2]", baseIdx);
    txType = 0xFF;
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) != 0)
        if (EdsParseValue(eds, valueBuf, &txType) != 0)
            txType = 0xFF;                     // 0x18000afa1: не разобрано — 0xFF

    evTimer = 0;
    if (rxTx == 1) {                          // TPDO: event timer в sub5
        sprintf(sec, "[%04Xsub5]", baseIdx);
        if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) != 0)
            if (EdsParseValue(eds, valueBuf, &evTimer) != 0)
                evTimer = 0;                  // 0x18000b47b: не разобрано — 0
    }

    sprintf(sec, "[%04Xsub0]", mapIdx);
    if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 ||
        EdsParseValue(eds, valueBuf, &cnt) != 0 || cnt == 0 || cnt >= 9) {
        I7565CPM_InstallPDO_List(port, node, (WORD)cobid, rxTx, pdoNo,
                                 (BYTE)txType, (WORD)evTimer, 0, map, 1);
        return 0;
    }
    for (j = 1; j <= cnt; j++) {
        sprintf(sec, "[%04Xsub%d]", mapIdx, j);
        if (EdsGetValue(eds, sec, "DefaultValue", valueBuf) == 0 ||
            EdsParseValue(eds, valueBuf, &map[j - 1]) != 0) {
            I7565CPM_InstallPDO_List(port, node, (WORD)cobid, rxTx, pdoNo,
                                     (BYTE)txType, (WORD)evTimer,
                                     (BYTE)(j - 1), map, 1);
            return 0;
        }
    }
    I7565CPM_InstallPDO_List(port, node, (WORD)cobid, rxTx, pdoNo,
                             (BYTE)txType, (WORD)evTimer, (BYTE)cnt, map, 1);
    return 0;
}

// Фоновая настройка по EDS-файлу (оригинал FUN_18000ABE0 / 18000B7A0 / B800)
static WORD ConfigureFromEDS(BYTE port, BYTE slot)
{
    EDS_PARAM *edsParam = &g_edsParam[slot];
    EDS_FILE eds;
    char valueBuf[100] = {0};                   // [оригинал] обнулённый буфер 100 Б
    WORD i;
    WORD result;

    memset(&eds, 0, sizeof(eds));
    eds.nodeId = edsParam->node;
    EdsInit(&eds, edsParam->path);
    EdsLoadFile(&eds);
    if (eds.size == 0 || eds.data == NULL) { g_syncStatus[slot] = 0x32; return 0x32; }

    result = I7565CPM_AddNode(port, edsParam->node, 2, edsParam->delay, edsParam->timeout, 1);
    if (result != 0) { g_syncStatus[slot] = (WORD)result; return result; }

    if (EdsGetValue(&eds, "[1000]", "DefaultValue", valueBuf) == 0) {
        g_syncStatus[slot] = 0x33;
        return 0x33;
    }

    I7565CPM_NMTChangeState(port, edsParam->node, 1, 1);   // запустить узел

    // [1005] SYNC COB-ID — обязательна; значение не разобрано -> 0x33, стоп
    if (EdsGetValue(&eds, "[1005]", "DefaultValue", valueBuf) != 0) {
        DWORD val = 0;
        if (EdsParseValue(&eds, valueBuf, &val) != 0) { g_syncStatus[slot] = 0x33; return 0x33; }   // 0x18000ad73
        result = I7565CPM_SetSYNC_List(port, edsParam->node, (WORD)val, 1);
        if (result != 0) { g_syncStatus[slot] = result; return result; }
    }

    // [1014] EMCY COB-ID — необязательна, значение 1..0x7FF
    if (EdsGetValue(&eds, "[1014]", "DefaultValue", valueBuf) != 0) {
        DWORD val = 0;
        if (EdsParseValue(&eds, valueBuf, &val) != 0) { g_syncStatus[slot] = 0x33; return 0x33; }   // 0x18000add9
        if (val <= 0x7FF && val != 0) {
            result = I7565CPM_SetEMCY_List(port, edsParam->node, (WORD)val, 1);
            if (result != 0) { g_syncStatus[slot] = result; return result; }
        }
    }

    for (i = 0; i < 0x200; i++)                   // RPDO: [1400+i]; первая отсутствующая [sub1] — конец списка
        if (EdsInstallPdo(port, edsParam->node, 0x1400 + i, (WORD)(i + 1), 0, &eds))
            break;
    for (i = 0; i < 0x200; i++)                   // TPDO: [1800+i] — то же
        if (EdsInstallPdo(port, edsParam->node, 0x1800 + i, (WORD)(i + 1), 1, &eds))
            break;

    free(eds.data);                               // (в оригинале утечка — данные не освобождались)
    g_syncStatus[slot] = 0;
    return CPM_NoError;
}

// поток настройки по EDS (оригинал FUN_18000B7A0)
static DWORD WINAPI EdsThreadProc(LPVOID param)
{
    PORT_ENTRY *pe = (PORT_ENTRY *)param;
    ConfigureFromEDS(pe->portNo, pe->slot);
    return 0;
}

//=========================================================================//
// §11. DLLMAIN                                                            //
//=========================================================================//

// Оригинал: CI7565CPMApp::CI7565CPMApp -> timeBeginPeriod(1)
// + инициализация глобальных структур (FUN_180001010).
BOOL WINAPI DllMain(HINSTANCE hInstDLL, DWORD reason, LPVOID reserved)
{
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hInstDLL);
        timeBeginPeriod(1);
        g_pdo = (REQ_REC *)calloc(8 * 42 * 128, sizeof(REQ_REC));
        g_sdo = (REQ_REC *)calloc(8 * 11 * 2047, sizeof(REQ_REC));
        if (!g_pdo || !g_sdo)
            return FALSE;
        InitGlobals();
        break;
    case DLL_PROCESS_DETACH:
        if (reserved == NULL) {
            timeEndPeriod(1);
            free(g_pdo);
            free(g_sdo);
        }
        break;
    }
    return TRUE;
}
